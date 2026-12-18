"""Account governance checks: audit logging, threat detection, keys and messaging.

Detection controls are treated as security findings here rather than as
compliance items, because their absence is what converts a contained incident
into an undetected one. An account with no CloudTrail cannot answer the only
question that matters after a credential leak: what did the attacker do.
"""

from __future__ import annotations

import json
from typing import List

from ..aws_api import AwsApi, as_list, policy_documents_are_wildcard, unwrap
from ..findings import Confidence, Finding, Severity
from .base import CheckContext, Outcome, TargetReport

REFS_LOGGING = [
    "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html",
    "https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/index.html",
]


def check_cloudtrail(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    result = api.json_rpc("cloudtrail", region, "DescribeTrails", {"includeShadowTrails": False})
    if not result.ok:
        report.record(
            f"cloudtrail:configuration[{region}]",
            Outcome.INCONCLUSIVE if result.denied else Outcome.ERROR,
            result.describe_failure(),
        )
        return

    trails = (result.data or {}).get("trailList", []) if isinstance(result.data, dict) else []
    account = report.facts.get("account_id", "unknown")

    if not trails:
        report.add(
            Finding(
                check_id="CLOUDTRAIL-NOT-CONFIGURED",
                title="No CloudTrail trail is configured",
                target=ctx.target.raw,
                resource=f"aws-account:{account}",
                service="CloudTrail",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                summary=f"cloudtrail:DescribeTrails returned no trail in {region}.",
                impact=(
                    "Without a trail there is no durable record of API activity. The 90-day "
                    "Event history console view is not a substitute: it cannot be queried at "
                    "scale, it excludes data events entirely, and it cannot be exported for "
                    "analysis. In practical terms, if a credential leaks the organisation "
                    "cannot determine what was accessed, cannot scope the breach for "
                    "notification obligations, and cannot prove that anything was not taken. "
                    "It also removes the detection substrate that GuardDuty and every "
                    "behavioural alert depend on, so an attacker operating entirely through "
                    "the AWS API is invisible."
                ),
                poc=f"aws cloudtrail describe-trails --region {region}   # empty trailList",
                validation_steps=["the CloudTrail API reports no configured trail in this region"],
                remediation=(
                    "Create an organisation-wide multi-region trail delivering to a dedicated "
                    "log-archive account, enable log file validation, encrypt with a KMS key the "
                    "workload accounts cannot delete, and add S3 and Lambda data events for "
                    "sensitive resources."
                ),
                evidence=[result.evidence] if result.evidence else [],
                references=REFS_LOGGING,
            )
        )
        report.record(f"cloudtrail:configuration[{region}]", Outcome.VULNERABLE, "no trail configured")
        return

    weaknesses: List[str] = []
    multi_region = False
    for trail in trails:
        name = trail.get("Name", "?")
        if trail.get("IsMultiRegionTrail"):
            multi_region = True
        if not trail.get("LogFileValidationEnabled"):
            weaknesses.append(f"{name}: log file validation disabled")
        if not trail.get("KmsKeyId"):
            weaknesses.append(f"{name}: logs are not encrypted with a KMS key")
        status = api.json_rpc(
            "cloudtrail", region, "GetTrailStatus", {"Name": trail.get("TrailARN") or name}
        )
        if status.ok and isinstance(status.data, dict) and not status.data.get("IsLogging"):
            weaknesses.append(f"{name}: trail exists but logging is stopped")
    if not multi_region:
        weaknesses.append("no multi-region trail: activity in other regions is not recorded")

    report.facts["cloudtrail_trails"] = len(trails)
    if not weaknesses:
        report.record(
            f"cloudtrail:configuration[{region}]", Outcome.NOT_VULNERABLE,
            f"{len(trails)} trail(s), multi-region, validated and encrypted",
        )
        return

    report.add(
        Finding(
            check_id="CLOUDTRAIL-WEAK-CONFIGURATION",
            title="CloudTrail is configured in a way that undermines its evidentiary value",
            target=ctx.target.raw,
            resource=f"aws-account:{account}",
            service="CloudTrail",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            summary="CloudTrail weaknesses: " + "; ".join(weaknesses[:6]) + ".",
            impact=(
                "Each of these weakens the trail in a way an attacker benefits from. Without "
                "log file validation, deleted or altered log files cannot be detected, so the "
                "record cannot be relied on in an investigation. Without KMS encryption, "
                "anyone who can read the log bucket reads the full API history, which is a "
                "detailed map of the environment. Without a multi-region trail, an attacker "
                "simply operates in a region that is not being recorded - a standard evasion "
                "step, and the reason AWS recommends multi-region trails by default. A trail "
                "that exists but has stopped logging is the worst case, because it produces "
                "the appearance of coverage without the substance."
            ),
            poc=(
                f"aws cloudtrail describe-trails --region {region}\n"
                f"aws cloudtrail get-trail-status --region {region} --name <trail>"
            ),
            validation_steps=[
                "trail configuration and status were read through the CloudTrail API",
                "the listed properties were absent or disabled",
            ],
            remediation=(
                "Enable IsMultiRegionTrail and LogFileValidationEnabled, set a KMS key, confirm "
                "IsLogging is true, and deliver logs to an account whose administrators are "
                "different from those of the workload accounts."
            ),
            evidence=[result.evidence] if result.evidence else [],
            references=REFS_LOGGING,
            details={"weaknesses": weaknesses},
        )
    )
    report.record(f"cloudtrail:configuration[{region}]", Outcome.VULNERABLE, "; ".join(weaknesses[:3]))


def check_guardduty(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    result = api.rest("guardduty", region, "GET", "/detector", action="ListDetectors")
    if not result.ok:
        report.record(
            f"guardduty:enabled[{region}]",
            Outcome.INCONCLUSIVE if result.denied else Outcome.ERROR,
            result.describe_failure(),
        )
        return

    detectors = (result.data or {}).get("detectorIds", []) if isinstance(result.data, dict) else []
    if detectors:
        report.record(
            f"guardduty:enabled[{region}]", Outcome.NOT_VULNERABLE,
            f"GuardDuty is enabled in {region}",
        )
        return

    report.add(
        Finding(
            check_id="GUARDDUTY-NOT-ENABLED",
            title="GuardDuty is not enabled in this region",
            target=ctx.target.raw,
            resource=f"{region}:guardduty",
            service="GuardDuty",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            summary=f"guardduty:ListDetectors returned no detector in {region}.",
            impact=(
                "GuardDuty is the control that notices the behaviour this assessment describes "
                "as possible: instance credentials being used from outside AWS after an SSRF, "
                "anomalous IAM calls preceding a privilege escalation, reconnaissance API "
                "sweeps, and connections to known malicious infrastructure. Without it, those "
                "actions produce CloudTrail entries that nobody reads. A region with no "
                "detector is also a natural place for an attacker to operate, since activity "
                "there raises no alert at all."
            ),
            poc=f"aws guardduty list-detectors --region {region}   # empty",
            validation_steps=["the GuardDuty API reports no detector in this region"],
            remediation=(
                "Enable GuardDuty in every region, including ones you do not use, and "
                "administer it from a delegated security account so workload administrators "
                "cannot disable it. Route findings to a monitored destination rather than the "
                "console."
            ),
            evidence=[result.evidence] if result.evidence else [],
            references=REFS_LOGGING,
        )
    )
    report.record(f"guardduty:enabled[{region}]", Outcome.VULNERABLE, "GuardDuty not enabled")


def check_kms(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    keys, failure = api.paginate_json("kms", region, "ListKeys", "Keys", token_field="Marker")
    if failure is not None:
        report.record(
            f"kms:key-policies[{region}]",
            Outcome.INCONCLUSIVE if failure.denied else Outcome.ERROR,
            failure.describe_failure(),
        )
        return

    no_rotation: List[str] = []
    exposed: List[str] = []
    for key in keys[: ctx.config.max_resources]:
        key_id = key.get("KeyId")
        if not key_id:
            continue
        metadata = api.json_rpc("kms", region, "DescribeKey", {"KeyId": key_id})
        if not metadata.ok:
            continue
        info = (metadata.data or {}).get("KeyMetadata", {})
        # AWS-managed keys rotate on their own schedule and cannot be changed.
        if info.get("KeyManager") != "CUSTOMER" or info.get("KeyState") != "Enabled":
            continue
        if info.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
            continue

        rotation = api.json_rpc("kms", region, "GetKeyRotationStatus", {"KeyId": key_id})
        if rotation.ok and isinstance(rotation.data, dict):
            if not rotation.data.get("KeyRotationEnabled"):
                no_rotation.append(f"{key_id} ({info.get('Description', '')[:40]})")

        policy = api.json_rpc(
            "kms", region, "GetKeyPolicy", {"KeyId": key_id, "PolicyName": "default"}
        )
        if policy.ok and isinstance(policy.data, dict):
            actions = policy_documents_are_wildcard(policy.data.get("Policy", "{}"))
            # The default key policy delegates to IAM via a root-account principal,
            # which is not a wildcard, so anything caught here is a real exposure.
            if actions:
                exposed.append(f"{key_id}: {', '.join(actions[:4])}")

    if exposed:
        report.add(
            Finding(
                check_id="KMS-KEY-POLICY-WILDCARD-PRINCIPAL",
                title="KMS key policy grants use of the key to any principal",
                target=ctx.target.raw,
                resource=f"{region}:kms",
                service="KMS",
                severity=Severity.CRITICAL,
                confidence=Confidence.CONFIRMED,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
                summary=(
                    f"{len(exposed)} customer-managed KMS key(s) in {region} have a key policy "
                    f"allowing Principal \"*\" with no condition: {'; '.join(exposed[:5])}"
                ),
                impact=(
                    "A KMS key policy is evaluated independently of IAM, so a wildcard principal "
                    "here grants access regardless of what any IAM policy says. Everything "
                    "encrypted with the key - S3 objects, EBS volumes, RDS storage, Secrets "
                    "Manager values - becomes decryptable by any AWS principal, which nullifies "
                    "encryption at rest as a control for those resources. If the policy also "
                    "permits schedule-key-deletion or disable, an attacker can render the data "
                    "permanently unrecoverable."
                ),
                poc=f"aws kms get-key-policy --region {region} --key-id <id> --policy-name default",
                validation_steps=[
                    "kms:GetKeyPolicy returned an Allow statement with Principal \"*\" and no "
                    "Condition",
                ],
                remediation=(
                    "Scope the key policy to the specific roles and services that must use the "
                    "key, and rotate the data keys by re-encrypting affected resources under a "
                    "new CMK."
                ),
                evidence=[],
                references=[],
                details={"keys": exposed},
            )
        )
    if no_rotation:
        report.add(
            Finding(
                check_id="KMS-KEY-ROTATION-DISABLED",
                title="Customer-managed KMS keys do not rotate automatically",
                target=ctx.target.raw,
                resource=f"{region}:kms",
                service="KMS",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                summary=(
                    f"{len(no_rotation)} enabled symmetric customer-managed key(s) in {region} "
                    f"have automatic rotation disabled: {', '.join(no_rotation[:6])}"
                ),
                impact=(
                    "Key material that never changes means a single compromise of that material "
                    "decrypts everything ever encrypted under the key, past and future, with no "
                    "natural expiry. Rotation limits that window without requiring any change to "
                    "applications, because KMS keeps prior backing keys for decryption."
                ),
                poc=f"aws kms get-key-rotation-status --region {region} --key-id <id>",
                validation_steps=[
                    "kms:GetKeyRotationStatus reports KeyRotationEnabled=false for these "
                    "customer-managed symmetric keys",
                ],
                remediation="Enable automatic annual rotation (kms:EnableKeyRotation) on every CMK.",
                evidence=[],
                references=[],
                details={"keys": no_rotation},
            )
        )

    if not exposed and not no_rotation:
        report.record(
            f"kms:key-policies[{region}]", Outcome.NOT_VULNERABLE,
            f"all customer-managed keys among {len(keys)} rotate and have scoped policies",
        )
    else:
        report.record(
            f"kms:key-policies[{region}]", Outcome.VULNERABLE,
            f"{len(exposed)} exposed key policy/policies, {len(no_rotation)} without rotation",
        )


def check_sns_sqs(ctx: CheckContext, report: TargetReport, api: AwsApi, region: str) -> None:
    """Topic and queue policies that anyone can publish to, subscribe to or read."""
    exposed_topics: List[str] = []
    exposed_queues: List[str] = []

    topics, topic_failure = api.paginate_query(
        "sns", region, "ListTopics", ("ListTopicsResult", "Topics"), token_field="NextToken"
    )
    for topic in topics[: ctx.config.max_resources]:
        arn = topic.get("TopicArn") if isinstance(topic, dict) else None
        if not arn:
            continue
        attributes = api.query("sns", region, "GetTopicAttributes", {"TopicArn": arn})
        if not attributes.ok:
            continue
        entries = as_list(
            unwrap(attributes.data, "GetTopicAttributesResult", "Attributes", "entry")
        )
        policy_text = next(
            (e.get("value") for e in entries if isinstance(e, dict) and e.get("key") == "Policy"),
            None,
        )
        actions = policy_documents_are_wildcard(policy_text or "{}")
        if actions:
            exposed_topics.append(f"{arn.split(':')[-1]}: {', '.join(actions[:4])}")

    queues, queue_failure = api.paginate_query(
        "sqs", region, "ListQueues", ("ListQueuesResult", "QueueUrls"), token_field="NextToken"
    )
    for queue_url in queues[: ctx.config.max_resources]:
        if not isinstance(queue_url, str):
            continue
        attributes = api.query(
            "sqs", region, "GetQueueAttributes",
            {"QueueUrl": queue_url, "AttributeName.1": "Policy"},
        )
        if not attributes.ok:
            continue
        entries = as_list(
            unwrap(attributes.data, "GetQueueAttributesResult", "Attribute")
        )
        policy_text = next(
            (e.get("Value") for e in entries if isinstance(e, dict) and e.get("Name") == "Policy"),
            None,
        )
        actions = policy_documents_are_wildcard(policy_text or "{}")
        if actions:
            exposed_queues.append(f"{queue_url.rsplit('/', 1)[-1]}: {', '.join(actions[:4])}")

    if topic_failure is not None and queue_failure is not None:
        report.record(
            f"messaging:resource-policies[{region}]",
            Outcome.INCONCLUSIVE if topic_failure.denied else Outcome.ERROR,
            topic_failure.describe_failure(),
        )
        return

    if not exposed_topics and not exposed_queues:
        report.record(
            f"messaging:resource-policies[{region}]", Outcome.NOT_VULNERABLE,
            f"no wildcard-principal policy on {len(topics)} topic(s) or {len(queues)} queue(s)",
        )
        return

    report.add(
        Finding(
            check_id="MESSAGING-PUBLIC-RESOURCE-POLICY",
            title="SNS topic or SQS queue is open to any AWS principal",
            target=ctx.target.raw,
            resource=f"{region}:sns-sqs",
            service="SNS/SQS",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L",
            summary=(
                f"{len(exposed_topics)} SNS topic(s) and {len(exposed_queues)} SQS queue(s) in "
                f"{region} have a resource policy allowing Principal \"*\" with no condition: "
                + "; ".join((exposed_topics + exposed_queues)[:5])
            ),
            impact=(
                "Where the policy permits subscribe or receive, an outsider reads the message "
                "stream, and these streams routinely carry order data, personal information, "
                "password-reset links and internal identifiers. Where it permits publish or "
                "send, an outsider injects messages into an internal pipeline: whatever "
                "consumes the queue will process attacker-controlled input as though it came "
                "from a trusted internal producer, which typically bypasses the validation "
                "applied at the edge. Where it permits delete, the pipeline can be silently "
                "starved of work."
            ),
            poc=(
                f"aws sns get-topic-attributes --region {region} --topic-arn <arn> "
                "--query Attributes.Policy\n"
                f"aws sqs get-queue-attributes --region {region} --queue-url <url> "
                "--attribute-names Policy"
            ),
            validation_steps=[
                "the resource policy of each listed topic or queue was retrieved",
                "it contains an Allow statement with Principal \"*\" and no Condition",
            ],
            remediation=(
                "Replace the wildcard with the specific account, role or service principals, "
                "and where a service must publish, constrain it with aws:SourceArn and "
                "aws:SourceAccount conditions."
            ),
            evidence=[],
            references=[],
            details={"topics": exposed_topics, "queues": exposed_queues},
        )
    )
    report.record(
        f"messaging:resource-policies[{region}]", Outcome.VULNERABLE,
        f"{len(exposed_topics)} topic(s), {len(exposed_queues)} queue(s) publicly scoped",
    )


def check_account_public_access_block(
    ctx: CheckContext, report: TargetReport, api: AwsApi, account: str
) -> None:
    """S3 Block Public Access at the account level is the backstop for every bucket."""
    if not account:
        report.record("s3:account-public-access-block", Outcome.SKIPPED, "account id unknown")
        return

    # s3control is addressed per account, so the host carries the account id.
    result = api.rest(
        "s3control", "us-east-1", "GET", "/v20180820/configuration/publicAccessBlock",
        action="GetPublicAccessBlock",
        host=f"{account}.s3-control.us-east-1.amazonaws.com",
    )

    if result.error_code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlock"):
        enabled = {}
    elif not result.ok:
        report.record(
            "s3:account-public-access-block",
            Outcome.INCONCLUSIVE if result.denied else Outcome.ERROR,
            result.describe_failure(),
        )
        return
    else:
        body = result.data if isinstance(result.data, dict) else {}
        enabled = body.get("PublicAccessBlockConfiguration", body)

    settings = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    missing = [
        name for name in settings if str(enabled.get(name, "false")).lower() not in ("true", "1")
    ]
    if not missing:
        report.record(
            "s3:account-public-access-block", Outcome.NOT_VULNERABLE,
            "all four account-level Block Public Access settings are enabled",
        )
        return

    report.add(
        Finding(
            check_id="S3-ACCOUNT-PUBLIC-ACCESS-BLOCK-OFF",
            title="Account-level S3 Block Public Access is not fully enabled",
            target=ctx.target.raw,
            resource=f"aws-account:{account}",
            service="S3",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            summary=(
                "The account-level Block Public Access configuration is missing: "
                + ", ".join(missing)
                + "."
            ),
            impact=(
                "Account-level Block Public Access is the one control that holds regardless of "
                "what any individual bucket policy or ACL says. Without it, a single mistaken "
                "ACL grant or an over-broad bucket policy - written by anyone with S3 write "
                "permissions, at any time in the future - makes data public immediately, with "
                "nothing to catch it. This is the difference between a misconfiguration that is "
                "prevented and one that is merely detected afterwards, and public S3 buckets "
                "remain one of the most common causes of large data exposures."
            ),
            poc=f"aws s3control get-public-access-block --account-id {account}",
            validation_steps=[
                "s3control:GetPublicAccessBlock was queried for this account",
                "the listed settings are absent or false",
            ],
            remediation=(
                "Enable all four settings at the account level "
                "(aws s3control put-public-access-block), and enforce it with an SCP so it "
                "cannot be turned off in member accounts."
            ),
            evidence=[result.evidence] if result.evidence else [],
            references=[
                "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
            ],
            details={"missing": missing},
        )
    )
    report.record(
        "s3:account-public-access-block", Outcome.VULNERABLE,
        "missing: " + ", ".join(missing),
    )
