"""Amazon Cognito identity pool checks - unauthenticated, and high impact.

A Cognito identity pool that permits unauthenticated identities will hand real,
signed AWS credentials to anybody who asks. That is a designed feature, not a
bug: it exists so a mobile app can call AWS before the user signs in. It becomes
a serious misconfiguration when the role attached to those unauthenticated
identities carries more than the narrow permissions the guest experience needs -
which is the norm rather than the exception, because the role is usually written
once and then broadened as the app grows.

The identity pool id is not secret. It is compiled into every mobile app binary
and shipped in the JavaScript of every web app that uses the pool, so treating
its obscurity as protection is not viable.

The probe here is deliberately bounded: it obtains credentials and calls
sts:GetCallerIdentity to prove they are real and to name the role. Using those
credentials to enumerate the account is exploitation rather than detection, so
it happens only with --authorized.
"""

from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple

from ..aws_api import AwsApi
from ..evidence import Evidence
from ..findings import Confidence, Finding, Severity
from ..sigv4 import Credentials, caller_identity
from .base import CheckContext, Outcome, TargetReport

COGNITO_REFERENCES = [
    "https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html",
    "https://github.com/RhinoSecurityLabs/cloudgoat",
    "https://github.com/ine-labs/AWSGoat",
]

# Read-only calls used, with --authorized, to establish what the guest role can
# actually reach. Each is a list operation that returns no record contents.
REACH_PROBES: Tuple[Tuple[str, str, str, str], ...] = (
    ("s3", "ListBuckets", "query", "every bucket name in the account"),
    ("dynamodb", "ListTables", "json", "every DynamoDB table name"),
    ("lambda", "ListFunctions", "rest", "every Lambda function and its configuration"),
    ("secretsmanager", "ListSecrets", "json", "every secret name in Secrets Manager"),
    ("iam", "ListUsers", "query", "every IAM user in the account"),
    ("ssm", "DescribeParameters", "json", "every SSM parameter name"),
)


def _unsigned_cognito_call(
    ctx: CheckContext, region: str, operation: str, payload: Dict[str, object]
) -> Tuple[Optional[dict], Evidence]:
    """Cognito Identity accepts these two operations with no signature at all."""
    url = f"https://cognito-identity.{region}.amazonaws.com/"
    body = json.dumps(payload).encode()
    result = ctx.client.request(
        "POST",
        url,
        f"cognito-identity:{operation}",
        headers={
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"AWSCognitoIdentityService.{operation}",
        },
        data=body,
    )
    if not result.ok:
        return None, result.evidence
    try:
        parsed = json.loads(result.text or "{}")
    except ValueError:
        return None, result.evidence
    if result.status and result.status >= 400:
        return None, result.evidence
    return parsed, result.evidence


def check_identity_pool(ctx: CheckContext, report: TargetReport) -> None:
    target = ctx.target
    pool_id = target.identity_pool_id or ""
    region = pool_id.split(":", 1)[0] if ":" in pool_id else target.effective_region
    report.service = "Cognito"
    report.resource = pool_id
    report.facts["identity_pool_id"] = pool_id
    report.facts["region"] = region

    evidence: List[Evidence] = []

    identity, get_id_evidence = _unsigned_cognito_call(
        ctx, region, "GetId", {"IdentityPoolId": pool_id}
    )
    evidence.append(get_id_evidence)

    if not identity or not identity.get("IdentityId"):
        report.record(
            "cognito:unauthenticated-identities",
            Outcome.NOT_VULNERABLE,
            "the identity pool refused to issue an identity to an unauthenticated caller "
            "(unauthenticated identities are disabled, or the pool id does not exist)",
            evidence,
        )
        return

    identity_id = identity["IdentityId"]
    report.facts["issued_identity_id"] = identity_id

    credentials_body, credentials_evidence = _unsigned_cognito_call(
        ctx, region, "GetCredentialsForIdentity", {"IdentityId": identity_id}
    )
    evidence.append(credentials_evidence)

    if not credentials_body or "Credentials" not in credentials_body:
        # An identity was issued but no role is attached, so no credentials are
        # obtainable. Worth recording, not worth reporting as an exposure.
        report.record(
            "cognito:unauthenticated-identities",
            Outcome.INCONCLUSIVE,
            "the pool issued an unauthenticated identity but returned no credentials; no "
            "unauthenticated role appears to be attached",
            evidence,
        )
        return

    raw = credentials_body["Credentials"]
    issued = Credentials(
        access_key=str(raw.get("AccessKeyId", "")),
        secret_key=str(raw.get("SecretKey", "")),
        session_token=str(raw.get("SessionToken", "")) or None,
        source="cognito-unauthenticated",
    )

    api_client = AwsApi(ctx.client, issued)
    account, arn = caller_identity(ctx.client, issued)
    evidence.extend([call.evidence for call in api_client.calls if call.evidence])

    if not arn:
        report.record(
            "cognito:unauthenticated-identities",
            Outcome.SUPPRESSED,
            "credentials were returned but sts:GetCallerIdentity did not validate them; "
            "not reported without proof that the credentials are usable",
            evidence,
        )
        return

    report.facts["unauthenticated_role_arn"] = arn
    report.facts["account_id"] = account

    reach: List[str] = []
    if ctx.config.authorized:
        reach = _probe_reach(ctx, api_client, region)
        report.facts["guest_role_reach"] = reach

    severity = Severity.CRITICAL if reach else Severity.HIGH
    vector = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"
        if reach
        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"
    )

    impact = [
        "Anyone on the internet can obtain valid, signed AWS credentials for this account "
        "by making two unauthenticated API calls. The credentials assume the role attached "
        f"to the pool for guest identities ({arn}), so every permission on that role is "
        "available to the public, and every action taken with them appears in CloudTrail as "
        "the guest role rather than as an attacker, which makes the activity hard to "
        "distinguish from legitimate use.",
    ]
    if reach:
        impact.append(
            "The credentials were used to confirm what the role actually reaches, and it "
            "extends well beyond a guest experience:"
        )
        impact.extend(f"  - {item}" for item in reach)
        impact.append(
            "This is not a theoretical over-grant. An anonymous internet user has read access "
            "to the resources listed above, and any write permission on the same role would "
            "let them modify them."
        )
    else:
        impact.append(
            "The permissions on the guest role were not enumerated during this assessment "
            "(re-run with --authorized to establish the exact reach). Assess that role "
            "directly: the exposure of this finding is precisely equal to what it grants."
        )

    report.add(
        Finding(
            check_id="COGNITO-UNAUTH-CREDENTIALS",
            title="Cognito identity pool issues AWS credentials to anonymous callers",
            target=target.raw,
            resource=pool_id,
            service="Cognito",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            cvss_vector=vector,
            summary=(
                f"Identity pool {pool_id} has unauthenticated identities enabled. Two unsigned "
                f"API calls produced working AWS credentials for {arn}"
                + (f" in account {account}." if account else ".")
            ),
            impact="\n".join(impact),
            poc="\n".join(
                [
                    "# 1. Obtain an identity - no credentials, no signature:",
                    f"aws cognito-identity get-id --identity-pool-id {pool_id} "
                    f"--region {region} --no-sign-request",
                    f"#   -> IdentityId: {identity_id}",
                    "",
                    "# 2. Exchange it for real AWS credentials:",
                    f"aws cognito-identity get-credentials-for-identity "
                    f"--identity-id {identity_id} --region {region} --no-sign-request",
                    "#   -> AccessKeyId / SecretKey / SessionToken",
                    "",
                    "# 3. Confirm they are valid AWS credentials:",
                    "export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...",
                    "aws sts get-caller-identity",
                    f"#   -> Arn: {arn}",
                    f"#   -> Account: {account or 'n/a'}",
                ]
                + (
                    ["", "# 4. What that role reaches:"]
                    + [f"#   {item}" for item in reach]
                    if reach
                    else []
                )
            ),
            validation_steps=[
                "cognito-identity:GetId returned an IdentityId to a completely unsigned request",
                "cognito-identity:GetCredentialsForIdentity returned an access key, secret and "
                "session token for that identity",
                "sts:GetCallerIdentity, signed with those credentials, returned a valid role "
                "ARN, proving the credentials are live rather than merely well-formed",
            ]
            + (
                ["read-only list operations succeeded with those credentials, establishing the "
                 "role reach shown above"]
                if reach
                else []
            ),
            remediation=(
                "If the application does not need guest access, disable unauthenticated "
                "identities on the pool (AllowUnauthenticatedIdentities=false). If it does, "
                "reduce the unauthenticated role to the minimum the guest experience requires "
                "and scope every statement to specific resource ARNs. Add "
                "amr-based conditions so authenticated-only resources cannot be reached by the "
                "guest role, and review CloudTrail for prior use of this role by unexpected "
                "source addresses."
            ),
            evidence=evidence,
            references=COGNITO_REFERENCES,
            details={
                "identity_pool": pool_id,
                "role_arn": arn,
                "account": account,
                "reach": reach,
            },
        )
    )
    report.record(
        "cognito:unauthenticated-identities",
        Outcome.VULNERABLE,
        f"anonymous callers receive credentials for {arn}",
        evidence,
    )


def _probe_reach(ctx: CheckContext, api: AwsApi, region: str) -> List[str]:
    """Establish what the guest role can actually read. Read-only, --authorized only."""
    reach: List[str] = []
    for service, operation, protocol, description in REACH_PROBES:
        if protocol == "query":
            result = api.query(service, region, operation)
        elif protocol == "json":
            result = api.json_rpc(service, region, operation, {})
        else:
            result = api.rest("lambda", region, "GET", "/2015-03-31/functions/", action=operation)
        if result.ok:
            reach.append(f"{service}:{operation} succeeded - the role can read {description}")
    return reach
