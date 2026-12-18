"""Credentialed assessment of a whole AWS account.

Global checks (IAM, account-level S3 Block Public Access) run once. Everything
else is regional and runs per region concurrently, because a misconfiguration
in an unused region is not less exploitable than one in the primary region - it
is more so, since nobody is watching it. That is precisely why the default is
every region the account has opted into rather than a convenient subset.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, List, Tuple

from ..aws_api import AwsApi
from ..sigv4 import caller_identity
from . import governance_checks, iam_checks, service_checks
from .base import CheckContext, Outcome, TargetReport

# (label, function) pairs executed once per region.
REGIONAL_CHECKS: Tuple[Tuple[str, Callable], ...] = (
    ("ec2:security-groups", service_checks.check_security_groups),
    ("ec2:instances", service_checks.check_instances),
    ("ec2:shared-artifacts", service_checks.check_public_snapshots_and_images),
    ("rds", service_checks.check_rds),
    ("lambda", service_checks.check_lambda),
    ("ecr", service_checks.check_ecr),
    ("codebuild", service_checks.check_codebuild),
    ("ssm", service_checks.check_parameter_store),
    ("secretsmanager", service_checks.check_secrets_manager),
    ("cloudtrail", governance_checks.check_cloudtrail),
    ("guardduty", governance_checks.check_guardduty),
    ("kms", governance_checks.check_kms),
    ("sns-sqs", governance_checks.check_sns_sqs),
)


def resolve_regions(ctx: CheckContext, api: AwsApi, report: TargetReport) -> List[str]:
    if ctx.config.regions:
        return list(ctx.config.regions)
    regions, failure = api.enabled_regions()
    if failure is not None:
        report.record(
            "account:region-discovery",
            Outcome.INCONCLUSIVE,
            f"ec2:DescribeRegions was not permitted ({failure.describe_failure()}); the "
            "assessment covers us-east-1 only. Pass --regions to name the regions to cover.",
        )
        return ["us-east-1"]
    if not ctx.config.all_regions and len(regions) > 20:
        regions = regions[:20]
    report.record(
        "account:region-discovery",
        Outcome.NOT_VULNERABLE,
        f"{len(regions)} enabled region(s) will be assessed: {', '.join(regions)}",
    )
    return regions


def run(ctx: CheckContext, report: TargetReport) -> None:
    report.service = "AWS account"

    if ctx.credentials is None:
        report.record(
            "account:assessment",
            Outcome.SKIPPED,
            "an account assessment needs AWS credentials; supply them with --profile or the "
            "AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY environment variables",
        )
        return

    api = AwsApi(ctx.client, ctx.credentials)
    account, arn = caller_identity(ctx.client, ctx.credentials)
    if not arn:
        report.record(
            "account:assessment",
            Outcome.ERROR,
            "sts:GetCallerIdentity failed, so the supplied credentials are not usable",
        )
        return

    account = account or ""
    report.resource = f"aws-account:{account or 'unknown'}"
    report.facts["account_id"] = account
    report.facts["scanning_identity"] = arn
    ctx.caller_account = account
    ctx.caller_arn = arn

    # --- global, account-scoped -------------------------------------------
    for label, check in (
        ("iam:privilege-escalation", lambda: iam_checks.check_privilege_escalation(ctx, report, api, arn, account)),
        ("iam:credential-hygiene", lambda: iam_checks.check_credential_hygiene(ctx, report, api)),
        ("iam:password-policy", lambda: iam_checks.check_password_policy(ctx, report, api)),
        ("iam:role-trust", lambda: iam_checks.check_role_trust_policies(ctx, report, api)),
        ("iam:wildcard-policies", lambda: iam_checks.check_admin_policies(ctx, report, api)),
        ("s3:account-bpa", lambda: governance_checks.check_account_public_access_block(ctx, report, api, account)),
    ):
        try:
            check()
        except Exception as exc:  # one failing check must not end the assessment
            report.errors.append(f"{label}: {type(exc).__name__}: {exc}")
            report.record(label, Outcome.ERROR, f"{type(exc).__name__}: {exc}")

    # --- regional ----------------------------------------------------------
    regions = resolve_regions(ctx, api, report)
    report.facts["regions_assessed"] = regions

    def run_region(region: str) -> None:
        region_api = AwsApi(ctx.client, ctx.credentials)
        for label, check in REGIONAL_CHECKS:
            try:
                check(ctx, report, region_api, region)
            except Exception as exc:
                report.errors.append(f"{label}[{region}]: {type(exc).__name__}: {exc}")
                report.record(f"{label}[{region}]", Outcome.ERROR, f"{type(exc).__name__}: {exc}")

    workers = min(8, max(1, len(regions)))
    if workers == 1:
        for region in regions:
            run_region(region)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(run_region, region): region for region in regions}
            for future in as_completed(futures):
                future.result()

    report.facts["api_calls"] = len(api.calls)
