"""Scan orchestration: dispatch each target to the right checks and collect results."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import __tool_name__, __version__
from .checks import account_scan, cognito_checks, network, s3, ssrf_checks, web
from .checks.base import CheckContext, Outcome, ScanConfig, TargetReport
from .findings import Confidence, Finding, sort_findings
from .http import HttpClient
from .sigv4 import Credentials
from .targets import Target, TargetKind


@dataclass
class ScanResult:
    reports: List[TargetReport] = field(default_factory=list)
    started_at: float = 0.0
    finished_at: float = 0.0
    request_stats: Dict[str, int] = field(default_factory=dict)
    scanning_identity: Optional[str] = None
    config: Optional[ScanConfig] = None

    @property
    def duration(self) -> float:
        return max(0.0, self.finished_at - self.started_at)

    def all_findings(self, min_confidence: Confidence = Confidence.CONFIRMED) -> List[Finding]:
        findings = [
            finding
            for report in self.reports
            for finding in report.findings
            if finding.confidence.rank >= min_confidence.rank
        ]
        return sort_findings(findings)

    def severity_counts(self, min_confidence: Confidence = Confidence.CONFIRMED) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for finding in self.all_findings(min_confidence):
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
        return counts

    def suppressed(self) -> List[TargetReport]:
        return [
            report
            for report in self.reports
            if any(probe.outcome is Outcome.SUPPRESSED for probe in report.probes)
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": {"name": __tool_name__, "version": __version__},
            "scan": {
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "duration_seconds": round(self.duration, 2),
                "targets": len(self.reports),
                "scanning_identity": self.scanning_identity,
                "http_requests": self.request_stats,
            },
            "summary": {
                "confirmed": self.severity_counts(Confidence.CONFIRMED),
                "including_probable": self.severity_counts(Confidence.PROBABLE),
            },
            "targets": [report.to_dict() for report in self.reports],
        }


def _run_unknown_http(ctx: CheckContext, report: TargetReport) -> None:
    """Resolve what a hostname actually is, then hand it to the right check."""
    target = ctx.target
    url = target.base_url() + (target.path if target.path and target.path != "/" else "/")
    fingerprint = web.fingerprint_service(ctx, url)
    report.facts["fingerprint"] = fingerprint.detail

    if fingerprint.service == "S3" or fingerprint.bucket:
        bucket = fingerprint.bucket
        authoritative = bucket is not None
        if not bucket:
            # AWS did not name the bucket in its response, so fall back to the
            # convention that a custom domain fronting S3 is served by a bucket
            # of the same name. That is a guess, and it is marked as one: a
            # guessed name that does not resolve must never become a takeover
            # claim.
            bucket = target.host
        report.record(
            "http:fingerprint",
            Outcome.NOT_VULNERABLE,
            f"{fingerprint.detail}; treating s3://{bucket} as the backing bucket"
            + ("" if authoritative else " (name inferred from the hostname, not confirmed by AWS)"),
            fingerprint.evidence,
        )
        s3_target = Target(
            raw=target.raw,
            kind=TargetKind.S3_BUCKET,
            host=target.host,
            scheme=target.scheme,
            path=target.path,
            bucket=bucket,
            key=target.key,
            region=target.region,
            is_custom_domain=target.is_custom_domain,
            is_website_endpoint=target.is_website_endpoint,
            bucket_name_is_authoritative=authoritative,
        )
        s3_ctx = CheckContext(
            client=ctx.client,
            config=ctx.config,
            target=s3_target,
            credentials=ctx.credentials,
            caller_account=ctx.caller_account,
            caller_arn=ctx.caller_arn,
        )
        s3.run(s3_ctx, report)
        web.check_cors(ctx, report, url, "S3")
        return

    if fingerprint.cloudfront:
        report.record("http:fingerprint", Outcome.NOT_VULNERABLE, fingerprint.detail, fingerprint.evidence)
        web.check_cloudfront(ctx, report)
        return

    web.check_generic_http(ctx, report, fingerprint)


DISPATCH: Dict[TargetKind, Callable[[CheckContext, TargetReport], None]] = {
    TargetKind.S3_BUCKET: s3.run,
    TargetKind.CLOUDFRONT: web.check_cloudfront,
    TargetKind.API_GATEWAY: web.check_api_gateway,
    TargetKind.LAMBDA_URL: web.check_lambda_url,
    TargetKind.RDS: network.check_database_exposure,
    TargetKind.COGNITO_IDENTITY_POOL: cognito_checks.check_identity_pool,
    TargetKind.AWS_ACCOUNT: account_scan.run,
    TargetKind.SSRF_ENDPOINT: ssrf_checks.check_ssrf_to_imds,
    TargetKind.UNKNOWN_HTTP: _run_unknown_http,
}


def scan_target(
    client: HttpClient,
    config: ScanConfig,
    target: Target,
    credentials: Optional[Credentials] = None,
    caller_account: Optional[str] = None,
    caller_arn: Optional[str] = None,
) -> TargetReport:
    report = TargetReport(target=target, service=target.kind.value, resource=target.label)
    ctx = CheckContext(
        client=client,
        config=config,
        target=target,
        credentials=credentials,
        caller_account=caller_account,
        caller_arn=caller_arn,
    )

    handler = DISPATCH.get(target.kind)
    try:
        if handler is not None:
            handler(ctx, report)
        elif target.kind is TargetKind.ELB:
            report.service = "Elastic Load Balancing"
            report.resource = target.host
            url = target.base_url() + (target.path if target.path != "/" else "/")
            fingerprint = web.fingerprint_service(ctx, url)
            report.record("http:fingerprint", Outcome.NOT_VULNERABLE, fingerprint.detail, fingerprint.evidence)
            web.check_cors(ctx, report, url, "Elastic Load Balancing")
        elif target.kind is TargetKind.ELASTIC_BEANSTALK:
            report.service = "Elastic Beanstalk"
            report.resource = target.host
            url = target.base_url() + (target.path if target.path != "/" else "/")
            fingerprint = web.fingerprint_service(ctx, url)
            report.record("http:fingerprint", Outcome.NOT_VULNERABLE, fingerprint.detail, fingerprint.evidence)
            web.check_cors(ctx, report, url, "Elastic Beanstalk")
        elif target.kind is TargetKind.S3_ACCESS_POINT:
            report.service = "S3 Access Point"
            report.resource = target.host
            report.facts["owner_account_id"] = target.account_id
            report.record(
                "s3:access-point",
                Outcome.SKIPPED,
                "S3 access points reject unsigned requests by design, so no unauthenticated "
                "test applies. The hostname itself discloses the owning AWS account id "
                f"({target.account_id}), which is useful for further enumeration.",
            )
        else:
            report.record("dispatch", Outcome.SKIPPED, f"no checks implemented for {target.kind.value}")
    except Exception as exc:  # a single bad target must never abort the scan
        report.errors.append(f"{type(exc).__name__}: {exc}")
        report.record("dispatch", Outcome.ERROR, f"{type(exc).__name__}: {exc}")

    return report


def scan(
    targets: List[Target],
    config: ScanConfig,
    client: HttpClient,
    credentials: Optional[Credentials] = None,
    caller_account: Optional[str] = None,
    caller_arn: Optional[str] = None,
    threads: int = 8,
    on_complete: Optional[Callable[[TargetReport], None]] = None,
) -> ScanResult:
    outcome = ScanResult(started_at=time.time(), config=config)
    outcome.scanning_identity = caller_arn

    if len(targets) == 1 or threads <= 1:
        for target in targets:
            report = scan_target(client, config, target, credentials, caller_account, caller_arn)
            outcome.reports.append(report)
            if on_complete:
                on_complete(report)
    else:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {
                pool.submit(
                    scan_target, client, config, target, credentials, caller_account, caller_arn
                ): target
                for target in targets
            }
            for future in as_completed(futures):
                report = future.result()
                outcome.reports.append(report)
                if on_complete:
                    on_complete(report)
        order = {target.raw: index for index, target in enumerate(targets)}
        outcome.reports.sort(key=lambda item: order.get(item.target.raw, 0))

    outcome.finished_at = time.time()
    outcome.request_stats = dict(client.stats)
    return outcome
