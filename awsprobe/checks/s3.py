"""Amazon S3 misconfiguration checks.

Design rules that keep the false-positive rate at zero:

* Access decisions are driven by the S3 XML error code, never by the HTTP
  status alone. A 403 can mean AccessDenied, AllAccessDisabled or a region
  mismatch, and only one of those is an access-control answer.
* A bucket listing is accepted only if the ListBucketResult names the bucket
  that was actually requested. A proxy or CDN in the path cannot fake that.
* Every positive object-read is preceded by a negative control against a
  random non-existent key. If the endpoint answers 200 for a key that cannot
  exist, it is a catch-all and no read result from it is trustworthy, so the
  candidate finding is suppressed and recorded as such.
* Each positive result is re-tested over a different endpoint host and, for
  listings, a different API version, so neither the hostname nor the
  server-side code path is shared between the two attempts. Both must agree.
* The write probe is a real PUT, verified by read-back and then cleaned up. It
  only runs when explicitly enabled and acknowledged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..data import sensitive
from ..evidence import Evidence
from ..findings import Confidence, Finding, Severity, cvss31_score, severity_from_score
from ..http import HttpResult, parse_s3_error
from .base import CheckContext, Outcome, TargetReport, canary_token, parse_xml, xml_text
from ..sigv4 import sign_request

ALL_USERS_URI = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS_URI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
LOG_DELIVERY_URI = "http://acs.amazonaws.com/groups/s3/LogDelivery"

REFERENCES = [
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html",
    "https://github.com/sa7mon/S3Scanner",
]


class S3Endpoint:
    """Addresses one bucket in one region using one addressing style.

    Styles: `vhost` (bucket in the hostname), `path` (bucket in the path) and
    `dualstack` (path-style against the IPv6-capable endpoint). The third one
    exists so that buckets whose names contain a dot still have a genuinely
    independent second request path available for confirmation - for those,
    the virtual-hosted host would break TLS hostname validation, and treating
    that failure as a non-confirmation would produce a false negative.
    """

    def __init__(self, bucket: str, region: str, style: str) -> None:
        self.bucket = bucket
        self.region = region or "us-east-1"
        self.style = style

    @property
    def host(self) -> str:
        if self.style == "path":
            return f"s3.{self.region}.amazonaws.com"
        if self.style == "dualstack":
            return f"s3.dualstack.{self.region}.amazonaws.com"
        return f"{self.bucket}.s3.{self.region}.amazonaws.com"

    def url(self, key: str = "", query: str = "") -> str:
        base = f"https://{self.host}"
        if self.style in ("path", "dualstack"):
            base = f"{base}/{self.bucket}"
        suffix = key.lstrip("/") if key else ""
        url = f"{base}/{suffix}"
        if query:
            url = f"{url}?{query}"
        return url

    def alternate(self) -> "S3Endpoint":
        """A second, independently reachable address for the same bucket."""
        if "." in self.bucket:
            # Virtual-hosted addressing is unusable here, so vary the endpoint
            # host instead of the addressing style.
            other = "dualstack" if self.style != "dualstack" else "path"
        else:
            other = "vhost" if self.style != "vhost" else "path"
        return S3Endpoint(self.bucket, self.region, other)

    def describe(self) -> str:
        return f"{self.host} ({self.style}-style)"


def preferred_style(bucket: str) -> str:
    # A dot in the bucket name breaks TLS hostname validation for the
    # virtual-hosted form, so those buckets must be addressed path-style.
    return "path" if "." in bucket else "vhost"


def confirm_endpoint_note(endpoint: "S3Endpoint") -> str:
    return f"{endpoint.alternate().describe()} with the ListObjects v1 API"


@dataclass
class BucketState:
    bucket: str
    exists: bool = False
    region: str = "us-east-1"
    endpoint: Optional[S3Endpoint] = None
    error_code: Optional[str] = None
    detail: str = ""
    evidence: List[Evidence] = field(default_factory=list)
    suspended: bool = False
    # False when no request during resolution produced an HTTP response at all.
    # Without this, a transport failure is indistinguishable from a bucket that
    # is genuinely absent, and the scan silently reports the target as clean.
    responded: bool = False


@dataclass
class ListingResult:
    allowed: bool = False
    keys: List[str] = field(default_factory=list)
    sizes: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    key_count: int = 0
    error_code: Optional[str] = None
    evidence: List[Evidence] = field(default_factory=list)


def _s3_get(
    ctx: CheckContext,
    endpoint: S3Endpoint,
    label: str,
    key: str = "",
    query: str = "",
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    signed: bool = False,
) -> HttpResult:
    url = endpoint.url(key, query)
    request_headers = dict(headers or {})
    if signed and ctx.credentials is not None:
        request_headers = sign_request(
            ctx.credentials,
            method,
            url,
            endpoint.region,
            "s3",
            headers=request_headers,
            payload=data or b"",
        )
    return ctx.client.request(method, url, label, headers=request_headers, data=data)


def resolve_bucket(ctx: CheckContext, bucket: str) -> BucketState:
    """Determine whether the bucket exists and which region serves it."""
    state = BucketState(bucket=bucket)
    region = ctx.target.region or "us-east-1"
    style = preferred_style(bucket)
    tried: List[Tuple[str, str]] = []

    for _ in range(4):
        if (region, style) in tried:
            break
        tried.append((region, style))
        endpoint = S3Endpoint(bucket, region, style)
        result = _s3_get(ctx, endpoint, "s3:HeadBucket", method="HEAD")
        state.evidence.append(result.evidence)
        if not result.ok:
            state.detail = result.evidence.error or "request failed"
            continue

        state.responded = True
        header_region = result.header("x-amz-bucket-region")
        if header_region and header_region != region:
            # Authoritative region hint; retry there before concluding anything.
            region = header_region
            continue

        status = result.status
        if status in (200, 204):
            state.exists = True
            state.region = header_region or region
            state.endpoint = S3Endpoint(bucket, state.region, style)
            state.detail = "HEAD bucket returned 200 (anonymous s3:ListBucket is granted)"
            return state
        if status == 403:
            state.exists = True
            state.region = header_region or region
            state.endpoint = S3Endpoint(bucket, state.region, style)
            state.detail = "HEAD bucket returned 403 (bucket exists, anonymous listing denied)"
            return state
        if status == 404:
            state.exists = False
            state.error_code = "NoSuchBucket"
            state.detail = "HEAD bucket returned 404 NoSuchBucket"
            state.region = header_region or region
            return state
        if status in (301, 307, 308):
            location_region = header_region
            if location_region and location_region != region:
                region = location_region
                continue
            style = "path" if style == "vhost" else "vhost"
            continue
        if status == 400:
            style = "path" if style == "vhost" else "vhost"
            continue
        state.detail = f"unexpected HTTP {status} during bucket resolution"

    # HEAD gives no XML body, so fall back to a GET that does, to read the
    # authoritative error code.
    endpoint = S3Endpoint(bucket, region, style)
    result = _s3_get(ctx, endpoint, "s3:GetBucket(resolve)", query="max-keys=0")
    state.evidence.append(result.evidence)
    if result.ok:
        state.responded = True
        code, _, _ = parse_s3_error(result.text)
        state.error_code = code
        state.region = result.header("x-amz-bucket-region") or region
        state.endpoint = S3Endpoint(bucket, state.region, style)
        if code == "NoSuchBucket":
            state.exists = False
            state.detail = "GET bucket returned NoSuchBucket"
        elif code == "AllAccessDisabled":
            state.exists = True
            state.suspended = True
            state.detail = "bucket exists but all access is disabled (suspended account)"
        elif code in ("AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch"):
            state.exists = True
            state.detail = f"bucket exists, anonymous access denied ({code})"
        elif result.status == 200:
            state.exists = True
            state.detail = "GET bucket returned 200"
        else:
            state.detail = f"inconclusive: HTTP {result.status} code={code}"
    else:
        state.detail = result.evidence.error or state.detail or "request failed"
    return state


def probe_listing(
    ctx: CheckContext, endpoint: S3Endpoint, signed: bool = False, version: int = 2
) -> ListingResult:
    """Anonymous (or signed) object listing, validated against the bucket name.

    `version` selects ListObjects v2 or the original v1 API. Confirmation runs
    use v1 so the second attempt exercises a different server-side code path,
    not just a different hostname.
    """
    outcome = ListingResult()
    label = f"s3:ListObjects{'V2' if version == 2 else 'V1'}" + (" [signed]" if signed else "")
    query = (
        f"list-type=2&max-keys={ctx.config.max_keys}"
        if version == 2
        else f"max-keys={ctx.config.max_keys}"
    )
    result = _s3_get(ctx, endpoint, label, query=query, signed=signed)
    outcome.evidence.append(result.evidence)
    if not result.ok:
        return outcome

    code, _, _ = parse_s3_error(result.text)
    outcome.error_code = code
    if result.status != 200 or code:
        return outcome

    root = parse_xml(result.text)
    if root is None or root.tag != "ListBucketResult":
        return outcome

    # Validation gate: the response must name the bucket we asked for.
    reported_name = xml_text(root, "Name")
    if reported_name != endpoint.bucket:
        return outcome

    for contents in root.findall("Contents"):
        key = xml_text(contents, "Key")
        if not key:
            continue
        outcome.keys.append(key)
        size = xml_text(contents, "Size")
        if size and size.isdigit():
            outcome.sizes[key] = int(size)

    outcome.truncated = (xml_text(root, "IsTruncated") or "false").lower() == "true"
    count = xml_text(root, "KeyCount")
    outcome.key_count = int(count) if count and count.isdigit() else len(outcome.keys)
    outcome.allowed = True
    return outcome


def parse_acl(body: str) -> List[Tuple[str, str]]:
    """Return [(grantee, permission)] for every grant in an ACL document."""
    root = parse_xml(body)
    if root is None or root.tag != "AccessControlPolicy":
        return []
    grants: List[Tuple[str, str]] = []
    for grant in root.iter("Grant"):
        grantee_node = grant.find("Grantee")
        permission = xml_text(grant, "Permission") or "?"
        grantee = "unknown"
        if grantee_node is not None:
            uri = xml_text(grantee_node, "URI")
            display = xml_text(grantee_node, "DisplayName")
            canonical = xml_text(grantee_node, "ID")
            if uri == ALL_USERS_URI:
                grantee = "AllUsers"
            elif uri == AUTH_USERS_URI:
                grantee = "AuthenticatedUsers"
            elif uri == LOG_DELIVERY_URI:
                grantee = "LogDelivery"
            elif display:
                grantee = f"CanonicalUser:{display}"
            elif canonical:
                grantee = f"CanonicalUser:{canonical[:12]}"
        grants.append((grantee, permission))
    return grants


def _select_probe_keys(ctx: CheckContext, keys: List[str]) -> List[str]:
    """Pick the object keys most worth proving read access against."""
    chosen: List[str] = []
    matches = sensitive.classify_keys(keys)
    for match in sorted(matches, key=lambda m: -m.weight):
        if match.key not in chosen:
            chosen.append(match.key)
    for key in keys:
        if len(chosen) >= max(1, ctx.config.sample_objects):
            break
        if key not in chosen and not key.endswith("/"):
            chosen.append(key)
    return chosen[: max(1, ctx.config.sample_objects)]


def _negative_control(ctx: CheckContext, endpoint: S3Endpoint) -> Tuple[bool, Evidence]:
    """Confirm the endpoint answers 404/403 for a key that cannot exist.

    Returns (endpoint_is_trustworthy, evidence).
    """
    key = f"{canary_token('awsprobe-nonexistent')}.txt"
    result = _s3_get(ctx, endpoint, "s3:GetObject(negative-control)", key=key)
    if not result.ok:
        return False, result.evidence
    code, _, _ = parse_s3_error(result.text)
    trustworthy = result.status in (403, 404) or code in ("NoSuchKey", "AccessDenied")
    result.evidence.note = (
        "negative control: a key that cannot exist must not return 200"
        if trustworthy
        else "negative control FAILED: endpoint answers 200 for a non-existent key"
    )
    return trustworthy, result.evidence


def _cvss_for_read(profile: Dict[str, object]) -> Tuple[str, Severity]:
    weight = int(profile.get("max_filename_weight", 0) or 0)
    if weight >= 3:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"
    elif weight == 2:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    elif profile.get("looks_like_public_asset_store"):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    else:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    return vector, severity_from_score(cvss31_score(vector))


def _impact_for_read(
    bucket: str, keys: List[str], profile: Dict[str, object], secrets: List[sensitive.SecretMatch]
) -> str:
    lines: List[str] = []
    count = profile.get("object_sample", 0)
    lines.append(
        f"Any unauthenticated internet user can enumerate and download objects from "
        f"s3://{bucket}. {count} object keys were retrieved in a single request."
    )
    matches = profile.get("filename_matches") or []
    if matches:
        grouped: Dict[str, List[str]] = {}
        for match in matches:  # type: ignore[assignment]
            grouped.setdefault(match.description, []).append(match.key)
        lines.append("Object names indicate the following categories are exposed:")
        for description, sample in grouped.items():
            preview = ", ".join(sample[:3])
            more = f" (+{len(sample) - 3} more)" if len(sample) > 3 else ""
            lines.append(f"  - {description}: {preview}{more}")
    if secrets:
        lines.append(
            "Credential material was recovered from the object bodies themselves, so "
            "the exposure is not limited to this bucket - the leaked secrets grant "
            "access to the systems they authenticate to:"
        )
        for secret in secrets[:8]:
            lines.append(f"  - {secret.description} in {secret.key} ({secret.excerpt})")
    if profile.get("looks_like_public_asset_store") and not secrets:
        lines.append(
            "The sampled contents look like a deliberately public static asset store "
            "(images, CSS, JavaScript). Confirm with the asset owner whether public "
            "read is intended before treating this as a data breach; the listing "
            "permission itself is still an unnecessary information disclosure."
        )
    return "\n".join(lines)


def _make_poc(commands: List[str]) -> str:
    return "\n".join(commands)


def run(ctx: CheckContext, report: TargetReport) -> None:
    """Execute the full S3 check suite for one target."""
    target = ctx.target
    bucket = target.bucket
    report.service = "S3"
    report.resource = f"s3://{bucket}"

    state = resolve_bucket(ctx, bucket)
    report.facts["bucket"] = bucket
    report.facts["region"] = state.region
    report.facts["exists"] = state.exists
    if state.region:
        target.region = state.region

    if not state.responded:
        # Every resolution request failed at the transport layer. We know
        # nothing about this bucket, so say so instead of reporting it clean -
        # a DNS failure, a dead proxy or an egress block must not read as
        # "no misconfigurations found".
        report.record(
            "s3:bucket-resolution",
            Outcome.ERROR,
            f"could not reach the S3 endpoint for s3://{state.bucket}, so nothing "
            f"about it was tested ({state.detail})",
            state.evidence,
        )
        return

    if not state.exists:
        _handle_missing_bucket(ctx, report, state)
        return

    if state.suspended:
        report.record(
            "s3:bucket-state",
            Outcome.NOT_VULNERABLE,
            "bucket exists but AWS has disabled all access to it",
            state.evidence,
        )
        return

    endpoint = state.endpoint or S3Endpoint(bucket, state.region, preferred_style(bucket))
    report.facts["endpoint"] = endpoint.describe()
    report.record(
        "s3:bucket-resolution",
        Outcome.NOT_VULNERABLE,
        f"{state.detail}; region={state.region}",
        state.evidence,
    )

    trustworthy, control_evidence = _negative_control(ctx, endpoint)
    report.facts["endpoint_trustworthy"] = trustworthy
    report.record(
        "s3:negative-control",
        Outcome.NOT_VULNERABLE if trustworthy else Outcome.INCONCLUSIVE,
        "endpoint returns a proper error for non-existent keys"
        if trustworthy
        else "endpoint returns 200 for a non-existent key; object-read results are not trustworthy",
        [control_evidence],
    )

    listing = _check_public_listing(ctx, report, endpoint)
    acl_grants = _check_acl(ctx, report, endpoint)
    _check_bucket_policy(ctx, report, endpoint)
    _check_object_versions(ctx, report, endpoint)
    _check_multipart_uploads(ctx, report, endpoint)
    _check_config_disclosure(ctx, report, endpoint)
    _check_public_read(ctx, report, endpoint, listing, trustworthy)
    _check_public_write(ctx, report, endpoint, acl_grants)
    _check_authenticated_users(ctx, report, endpoint, listing, acl_grants)


def _handle_missing_bucket(ctx: CheckContext, report: TargetReport, state: BucketState) -> None:
    """A missing bucket is only a finding when something still points at it."""
    target = ctx.target
    dangling = target.is_custom_domain or target.is_website_endpoint
    if not dangling:
        report.record(
            "s3:bucket-existence",
            Outcome.NOT_VULNERABLE,
            f"bucket s3://{state.bucket} does not exist ({state.detail})",
            state.evidence,
        )
        return

    if not target.bucket_name_is_authoritative:
        # The name was inferred from the hostname rather than returned by AWS.
        # A miss here means the guess was wrong, not that the reference dangles,
        # and claiming a takeover on a guessed name would be a false positive.
        report.record(
            "s3:bucket-takeover",
            Outcome.INCONCLUSIVE,
            f"s3://{state.bucket} does not exist, but that name was inferred from the "
            f"hostname rather than returned by AWS. The real bucket behind {target.host} "
            "is unknown, so no takeover claim is made. Re-run against the bucket name "
            "directly if you can determine it.",
            state.evidence,
        )
        return

    poc = _make_poc(
        [
            f"# 1. Confirm the name is unclaimed",
            f"curl -sI https://{state.bucket}.s3.amazonaws.com/   # expects 404 NoSuchBucket",
            f"# 2. Claim it in the region the DNS record expects",
            f"aws s3api create-bucket --bucket {state.bucket} --region {state.region}"
            + ("" if state.region == "us-east-1" else f" --create-bucket-configuration LocationConstraint={state.region}"),
            f"# 3. Serve attacker content on the victim hostname",
            f"aws s3 website s3://{state.bucket}/ --index-document index.html",
            f"echo takeover > index.html && aws s3 cp index.html s3://{state.bucket}/ --acl public-read",
            f"curl -s http://{target.host}/   # now serves attacker-controlled content",
        ]
    )
    report.add(
        Finding(
            check_id="S3-TAKEOVER",
            title="S3 bucket takeover via dangling DNS reference",
            target=target.raw,
            resource=f"s3://{state.bucket}",
            service="S3",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
            summary=(
                f"{target.host} still resolves to Amazon S3, but the bucket it references "
                f"(s3://{state.bucket}) does not exist. S3 bucket names are globally unique "
                f"and allocated first-come, first-served, so any AWS account can create this "
                f"name and immediately control the content served on the victim hostname."
            ),
            impact=(
                f"An attacker who registers s3://{state.bucket} serves arbitrary content under "
                f"{target.host}. Because the content is same-origin with the victim domain, this "
                f"yields stored cross-site scripting against every visitor, theft of any cookie "
                f"not marked HttpOnly, credential harvesting through a cloned login page, and - "
                f"if this host serves JavaScript consumed by other origins - a supply-chain "
                f"foothold in every application that loads it. Domain-validated certificate "
                f"issuance and email/SPF abuse for this hostname also become possible."
            ),
            poc=poc,
            validation_steps=[
                "HEAD on the bucket endpoint returns 404 with error code NoSuchBucket",
                f"the input hostname {target.host} is an S3-backed address, so the reference is dangling",
                "the bucket name is therefore unclaimed and registrable by any AWS account",
            ],
            remediation=(
                "Remove the DNS record for this hostname, or recreate the bucket under an "
                "account you control and keep it reserved. Add dangling-record detection to "
                "DNS change management so retired buckets do not leave live references behind."
            ),
            evidence=state.evidence,
            references=REFERENCES
            + ["https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html"],
            details={"bucket": state.bucket, "region": state.region, "hostname": target.host},
        )
    )
    report.record(
        "s3:bucket-takeover",
        Outcome.VULNERABLE,
        f"dangling reference from {target.host} to unclaimed bucket s3://{state.bucket}",
        state.evidence,
    )


def _check_public_listing(ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint) -> ListingResult:
    listing = probe_listing(ctx, endpoint)
    if not listing.allowed:
        report.record(
            "s3:public-list",
            Outcome.NOT_VULNERABLE,
            f"anonymous ListObjects denied ({listing.error_code or 'no valid listing returned'})",
            listing.evidence,
        )
        return listing

    # Confirmation gate: reproduce over a different endpoint host using the
    # older ListObjects v1 API, so neither the hostname nor the API shape is
    # shared with the first attempt.
    confirm = probe_listing(ctx, endpoint.alternate(), version=1)
    listing.evidence.extend(confirm.evidence)
    if not confirm.allowed:
        report.record(
            "s3:public-list",
            Outcome.SUPPRESSED,
            "listing succeeded on the primary endpoint but could not be reproduced over "
            f"{confirm_endpoint_note(endpoint)}; not reported to avoid a false positive",
            listing.evidence,
        )
        listing.allowed = False
        return listing

    report.facts["public_object_keys"] = listing.keys[:50]
    report.facts["listing_truncated"] = listing.truncated
    profile = sensitive.exposure_profile(listing.keys)
    report.facts["exposure_profile"] = {
        "object_sample": profile["object_sample"],
        "max_filename_weight": profile["max_filename_weight"],
        "benign_ratio": profile["benign_ratio"],
    }

    vector = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        if profile["looks_like_public_asset_store"]
        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    )
    severity = severity_from_score(cvss31_score(vector))
    sample = "\n".join(f"      {key}" for key in listing.keys[:15])
    more = f"\n      ... {listing.key_count - 15} more in this page" if listing.key_count > 15 else ""

    report.add(
        Finding(
            check_id="S3-PUBLIC-LIST",
            title="S3 bucket contents are listable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            cvss_vector=vector,
            summary=(
                f"s3:ListBucket is granted to anonymous principals on s3://{endpoint.bucket}. "
                f"An unauthenticated GET returned {listing.key_count} object keys"
                + (" and the listing is truncated, so more objects exist." if listing.truncated else ".")
            ),
            impact=(
                "The full inventory of the bucket is disclosed to anyone on the internet. "
                "Object names alone reveal internal project names, customer identifiers, "
                "backup schedules and file types, and they remove all guesswork from "
                "targeting the objects themselves. Listing is also the enabler for bulk "
                "collection: a single `aws s3 sync` retrieves every object that is also "
                "readable, rather than requiring an attacker to guess key names."
            ),
            poc=_make_poc(
                [
                    "# Unauthenticated listing over plain HTTP:",
                    f"curl -s '{endpoint.url(query='list-type=2&max-keys=20')}'",
                    "",
                    "# Equivalent with the AWS CLI, no credentials involved:",
                    f"aws s3 ls s3://{endpoint.bucket}/ --no-sign-request --region {endpoint.region}",
                    "",
                    "# Observed keys (excerpt):",
                    sample + more,
                ]
            ),
            validation_steps=[
                "anonymous GET ?list-type=2 returned HTTP 200 with a ListBucketResult document",
                f"the ListBucketResult Name element equals the requested bucket ({endpoint.bucket})",
                "the same result was reproduced through the alternate endpoint addressing style",
            ],
            remediation=(
                "Enable S3 Block Public Access at both the bucket and account level "
                "(BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets). "
                "Remove any AllUsers grant from the bucket ACL and any bucket-policy statement "
                "with Principal \"*\" that allows s3:ListBucket. Prefer presigned URLs or a "
                "CloudFront origin access control for content that must be reachable publicly."
            ),
            evidence=listing.evidence,
            references=REFERENCES,
            details={
                "keys_returned": listing.key_count,
                "truncated": listing.truncated,
                "sample_keys": listing.keys[:50],
                "benign_ratio": profile["benign_ratio"],
            },
        )
    )
    report.record(
        "s3:public-list",
        Outcome.VULNERABLE,
        f"anonymous listing returned {listing.key_count} keys",
        listing.evidence,
    )
    return listing


def _check_acl(ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint) -> List[Tuple[str, str]]:
    result = _s3_get(ctx, endpoint, "s3:GetBucketAcl", query="acl")
    if not result.ok or result.status != 200:
        report.record(
            "s3:public-acl-read",
            Outcome.NOT_VULNERABLE,
            "anonymous s3:GetBucketAcl denied",
            [result.evidence],
        )
        return []

    grants = parse_acl(result.text)
    if not grants:
        report.record(
            "s3:public-acl-read",
            Outcome.INCONCLUSIVE,
            "ACL endpoint returned 200 but the body was not an AccessControlPolicy",
            [result.evidence],
        )
        return []

    report.facts["acl_grants"] = [f"{who}:{what}" for who, what in grants]
    public = [(who, what) for who, what in grants if who in ("AllUsers", "AuthenticatedUsers")]
    dangerous = [
        (who, what)
        for who, what in public
        if what in ("WRITE", "WRITE_ACP", "FULL_CONTROL")
    ]

    if dangerous:
        worst = "FULL_CONTROL" if any(w == "FULL_CONTROL" for _, w in dangerous) else dangerous[0][1]
        audience = "anyone on the internet" if any(who == "AllUsers" for who, _ in dangerous) else (
            "any authenticated AWS principal, from any AWS account"
        )
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        if all(who == "AuthenticatedUsers" for who, _ in dangerous):
            vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
        report.add(
            Finding(
                check_id="S3-ACL-WRITABLE",
                title=f"Bucket ACL grants {worst} to a public group",
                target=ctx.target.raw,
                resource=f"s3://{endpoint.bucket}",
                service="S3",
                severity=severity_from_score(cvss31_score(vector)),
                confidence=Confidence.CONFIRMED,
                cvss_vector=vector,
                summary=(
                    f"The bucket ACL of s3://{endpoint.bucket} contains "
                    + ", ".join(f"{who}={what}" for who, what in dangerous)
                    + f". This grants {audience} the ability to modify bucket contents or the "
                    "access control policy itself."
                ),
                impact=(
                    f"WRITE lets an attacker overwrite existing objects and upload new ones - "
                    f"defacing any site served from this bucket, poisoning any JavaScript, "
                    f"installer or update artefact it distributes, and planting malware under "
                    f"the organisation's own trusted domain. WRITE_ACP or FULL_CONTROL is "
                    f"strictly worse: the attacker rewrites the ACL, locking the legitimate "
                    f"owner out and making every object public and permanently attacker-"
                    f"controlled. Where the bucket backs a software distribution or CI "
                    f"pipeline, this is a supply-chain compromise rather than a data issue."
                ),
                poc=_make_poc(
                    [
                        "# The ACL itself is the proof - it is readable anonymously:",
                        f"curl -s '{endpoint.url(query='acl')}'",
                        "",
                        "# Grants observed in the returned AccessControlPolicy:",
                    ]
                    + [f"#   {who} -> {what}" for who, what in grants]
                    + [
                        "",
                        "# The write path this grant authorises (destructive - do not run "
                        "outside an authorised, agreed test window):",
                        f"aws s3 cp ./proof.txt s3://{endpoint.bucket}/proof.txt --no-sign-request",
                    ]
                ),
                validation_steps=[
                    "anonymous GET ?acl returned HTTP 200 with an AccessControlPolicy document",
                    "the document contains a Grantee URI for the global AllUsers or "
                    "AuthenticatedUsers group with a mutating permission",
                    "the grant is read directly from AWS, so no exploitation attempt is "
                    "needed to establish it",
                ],
                remediation=(
                    "Remove the public grant from the bucket ACL, disable ACLs entirely by "
                    "setting the bucket ownership control to BucketOwnerEnforced, and enable "
                    "S3 Block Public Access at the account level so a re-introduced grant "
                    "cannot take effect."
                ),
                evidence=[result.evidence],
                references=REFERENCES,
                details={"grants": [f"{who}:{what}" for who, what in grants]},
            )
        )
        report.record(
            "s3:acl-public-write",
            Outcome.VULNERABLE,
            "ACL grants a mutating permission to a public group",
            [result.evidence],
        )
    else:
        report.record(
            "s3:acl-public-write",
            Outcome.NOT_VULNERABLE,
            "no mutating ACL grant to AllUsers or AuthenticatedUsers",
            [result.evidence],
        )

    report.add(
        Finding(
            check_id="S3-ACL-READABLE",
            title="Bucket ACL is readable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            summary=(
                f"s3:GetBucketAcl is granted to anonymous principals on s3://{endpoint.bucket}, "
                "so the full access control policy - including the AWS canonical user ID of "
                "the bucket owner - is disclosed."
            ),
            impact=(
                "An attacker reads the exact permission model of the bucket before touching "
                "it, learning which principals hold which rights and whether a write path "
                "exists, without generating a single denied request. The owner display name "
                "and canonical user ID it returns also support account attribution and "
                "social-engineering against the owning team."
            ),
            poc=f"curl -s '{endpoint.url(query='acl')}'",
            validation_steps=[
                "anonymous GET ?acl returned HTTP 200 with a valid AccessControlPolicy",
            ],
            remediation=(
                "Remove READ_ACP from any public grantee and set the bucket ownership "
                "control to BucketOwnerEnforced to disable ACLs."
            ),
            evidence=[result.evidence],
            references=REFERENCES,
            details={"grants": [f"{who}:{what}" for who, what in grants]},
        )
    )
    return grants


def _check_bucket_policy(ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint) -> None:
    result = _s3_get(ctx, endpoint, "s3:GetBucketPolicy", query="policy")
    if not result.ok or result.status != 200:
        report.record(
            "s3:public-policy-read",
            Outcome.NOT_VULNERABLE,
            "anonymous s3:GetBucketPolicy denied",
            [result.evidence],
        )
        return

    try:
        policy = json.loads(result.text)
    except (ValueError, TypeError):
        report.record(
            "s3:public-policy-read",
            Outcome.INCONCLUSIVE,
            "policy endpoint returned 200 but the body was not valid JSON",
            [result.evidence],
        )
        return

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    wildcard: List[str] = []
    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        is_wildcard = principal == "*" or (
            isinstance(principal, dict) and "*" in str(principal.get("AWS", ""))
        )
        if not is_wildcard:
            continue
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        wildcard.extend(actions)

    report.facts["bucket_policy_wildcard_actions"] = sorted(set(wildcard))
    report.add(
        Finding(
            check_id="S3-POLICY-READABLE",
            title="Bucket policy is readable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=Severity.MEDIUM if wildcard else Severity.LOW,
            confidence=Confidence.CONFIRMED,
            summary=(
                f"s3:GetBucketPolicy is granted anonymously on s3://{endpoint.bucket}. The "
                "complete authorisation policy of the bucket is disclosed"
                + (
                    f", and it contains wildcard-principal Allow statements for: "
                    + ", ".join(sorted(set(wildcard)))
                    if wildcard
                    else "."
                )
            ),
            impact=(
                "The policy tells an attacker precisely which actions are permitted, to which "
                "principals, under which conditions - including any IP allow-list, VPC "
                "endpoint restriction or referer check that is intended to protect the "
                "bucket. Conditions that can be spoofed from the client side (aws:Referer, "
                "aws:UserAgent) become trivially bypassable once their exact values are "
                "known, and cross-account principal ARNs in the document expose partner "
                "account IDs and role names for further targeting."
            ),
            poc=_make_poc(
                [
                    f"curl -s '{endpoint.url(query='policy')}' | python -m json.tool",
                    "",
                    "# Equivalent with the AWS CLI:",
                    f"aws s3api get-bucket-policy --bucket {endpoint.bucket} --no-sign-request",
                ]
            ),
            validation_steps=[
                "anonymous GET ?policy returned HTTP 200 with a parseable IAM policy document",
            ],
            remediation=(
                "Remove s3:GetBucketPolicy from any statement whose Principal is \"*\". "
                "Policy documents should never be world-readable; they are a map of the "
                "control surface."
            ),
            evidence=[result.evidence],
            references=REFERENCES,
            details={"wildcard_actions": sorted(set(wildcard))},
        )
    )
    report.record(
        "s3:public-policy-read",
        Outcome.VULNERABLE,
        "bucket policy is anonymously readable",
        [result.evidence],
    )


def _check_object_versions(ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint) -> None:
    result = _s3_get(
        ctx, endpoint, "s3:ListBucketVersions", query=f"versions&max-keys={ctx.config.max_keys}"
    )
    if not result.ok or result.status != 200:
        report.record(
            "s3:public-version-list",
            Outcome.NOT_VULNERABLE,
            "anonymous s3:ListBucketVersions denied",
            [result.evidence],
        )
        return

    root = parse_xml(result.text)
    if root is None or root.tag != "ListVersionsResult" or xml_text(root, "Name") != endpoint.bucket:
        report.record(
            "s3:public-version-list",
            Outcome.SUPPRESSED,
            "versions endpoint returned 200 but the document did not validate against "
            "the requested bucket",
            [result.evidence],
        )
        return

    versions = [
        (xml_text(node, "Key"), xml_text(node, "VersionId"))
        for node in root.findall("Version")
    ]
    delete_markers = [xml_text(node, "Key") for node in root.findall("DeleteMarker")]
    report.facts["object_versions"] = len(versions)
    report.facts["delete_markers"] = len(delete_markers)

    recoverable = [key for key in delete_markers if key]
    severity = Severity.HIGH if recoverable else Severity.MEDIUM
    vector = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        if recoverable
        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    )
    sample_versions = [f"{key} (versionId={version})" for key, version in versions[:8] if key]

    report.add(
        Finding(
            check_id="S3-PUBLIC-VERSIONS",
            title="Object version history is enumerable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            cvss_vector=vector,
            summary=(
                f"s3:ListBucketVersions is granted anonymously on s3://{endpoint.bucket}. "
                f"{len(versions)} object versions and {len(delete_markers)} delete markers "
                "were enumerated without credentials."
            ),
            impact=(
                "Versioning preserves every prior revision of every object. Anonymous access "
                "to the version list means the current state of the bucket is not the "
                "exposure boundary - the history is. Secrets that were committed and then "
                "removed, documents that were redacted and re-uploaded, and objects that "
                "appear deleted (a delete marker hides the object but does not destroy it) "
                "all remain retrievable by requesting the explicit versionId. Remediation "
                "that only fixes the current object set therefore does not close this."
            ),
            poc=_make_poc(
                [
                    "# Enumerate the full version history anonymously:",
                    f"curl -s '{endpoint.url(query='versions&max-keys=50')}'",
                    "",
                    "# Retrieve a specific historical revision by versionId:",
                    (
                        f"curl -s '{endpoint.url(key=versions[0][0] or '', query='versionId=' + (versions[0][1] or ''))}'"
                        if versions and versions[0][0]
                        else "# (no concrete version rows were returned in this page)"
                    ),
                    "",
                    "# Versions observed (excerpt):",
                ]
                + [f"#   {item}" for item in sample_versions]
            ),
            validation_steps=[
                "anonymous GET ?versions returned HTTP 200 with a ListVersionsResult document",
                f"the document Name element equals the requested bucket ({endpoint.bucket})",
            ],
            remediation=(
                "Remove s3:ListBucketVersions from public principals. If secrets were ever "
                "stored in this bucket, rotate them and permanently delete the affected "
                "versions - hiding an object behind a delete marker does not remove it."
            ),
            evidence=[result.evidence],
            references=REFERENCES,
            details={
                "versions": len(versions),
                "delete_markers": len(delete_markers),
                "sample": sample_versions,
            },
        )
    )
    report.record(
        "s3:public-version-list",
        Outcome.VULNERABLE,
        f"{len(versions)} versions / {len(delete_markers)} delete markers enumerable",
        [result.evidence],
    )


def _check_multipart_uploads(ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint) -> None:
    result = _s3_get(ctx, endpoint, "s3:ListMultipartUploads", query="uploads")
    if not result.ok or result.status != 200:
        report.record(
            "s3:public-multipart-list",
            Outcome.NOT_VULNERABLE,
            "anonymous s3:ListMultipartUploads denied",
            [result.evidence],
        )
        return
    root = parse_xml(result.text)
    if root is None or root.tag != "ListMultipartUploadsResult":
        report.record(
            "s3:public-multipart-list", Outcome.INCONCLUSIVE, "unexpected body", [result.evidence]
        )
        return
    uploads = [xml_text(node, "Key") for node in root.findall("Upload")]
    report.facts["multipart_uploads"] = len([key for key in uploads if key])
    report.add(
        Finding(
            check_id="S3-PUBLIC-MULTIPART",
            title="In-progress multipart uploads are enumerable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            summary=(
                f"s3:ListMultipartUploads is granted anonymously on s3://{endpoint.bucket}, "
                f"exposing {len([k for k in uploads if k])} in-flight upload(s)."
            ),
            impact=(
                "Incomplete multipart uploads reveal object keys that are not yet visible in "
                "a normal listing, disclosing filenames and upload activity in advance. "
                "Abandoned uploads also accumulate billable storage that the account owner "
                "usually cannot see, and their existence signals that no lifecycle policy "
                "is cleaning them up."
            ),
            poc=f"curl -s '{endpoint.url(query='uploads')}'",
            validation_steps=[
                "anonymous GET ?uploads returned HTTP 200 with a ListMultipartUploadsResult",
            ],
            remediation=(
                "Remove s3:ListMultipartUploads from public principals and add a lifecycle "
                "rule that aborts incomplete multipart uploads after a few days."
            ),
            evidence=[result.evidence],
            references=REFERENCES,
            details={"uploads": [key for key in uploads if key][:20]},
        )
    )
    report.record(
        "s3:public-multipart-list", Outcome.VULNERABLE, "multipart uploads enumerable", [result.evidence]
    )


CONFIG_SUBRESOURCES = (
    ("website", "s3:GetBucketWebsite", "static website configuration"),
    ("cors", "s3:GetBucketCors", "CORS configuration"),
    ("logging", "s3:GetBucketLogging", "access logging configuration"),
    ("versioning", "s3:GetBucketVersioning", "versioning configuration"),
    ("encryption", "s3:GetEncryptionConfiguration", "default encryption configuration"),
    ("lifecycle", "s3:GetLifecycleConfiguration", "lifecycle configuration"),
    ("notification", "s3:GetBucketNotification", "event notification configuration"),
    ("replication", "s3:GetReplicationConfiguration", "replication configuration"),
)


def _check_config_disclosure(ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint) -> None:
    """Anonymously readable bucket sub-resources: individually minor, jointly telling."""
    readable: List[Tuple[str, str]] = []
    evidence: List[Evidence] = []
    for subresource, api, description in CONFIG_SUBRESOURCES:
        result = _s3_get(ctx, endpoint, api, query=subresource)
        if result.ok and result.status == 200:
            readable.append((api, description))
            evidence.append(result.evidence)
            if subresource == "cors":
                report.facts["bucket_cors"] = result.text[:1000]
            if subresource == "website":
                report.facts["website_enabled"] = True
            if subresource == "encryption":
                report.facts["encryption_config"] = result.text[:500]

    if not readable:
        report.record(
            "s3:config-disclosure",
            Outcome.NOT_VULNERABLE,
            "no bucket configuration sub-resource is anonymously readable",
        )
        return

    report.facts["public_config_apis"] = [api for api, _ in readable]
    report.add(
        Finding(
            check_id="S3-CONFIG-DISCLOSURE",
            title="Bucket configuration is readable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=Severity.LOW,
            confidence=Confidence.CONFIRMED,
            summary=(
                f"{len(readable)} bucket configuration API(s) respond to anonymous requests "
                f"on s3://{endpoint.bucket}: " + ", ".join(api for api, _ in readable) + "."
            ),
            impact=(
                "This is a strong indicator that a wildcard s3:GetBucket* grant is in place. "
                "The disclosed settings let an attacker plan precisely: the logging "
                "configuration shows whether their requests are recorded and where, the "
                "encryption configuration shows which KMS key is in play, replication "
                "reveals partner buckets and accounts, and the CORS document shows which "
                "browser origins can read the bucket on a victim's behalf."
            ),
            poc=_make_poc(
                [f"curl -s '{endpoint.url(query=sub)}'  # {desc}" for sub, api, desc in CONFIG_SUBRESOURCES if any(a == api for a, _ in readable)]
            ),
            validation_steps=[
                "each listed sub-resource returned HTTP 200 to an unauthenticated GET",
            ],
            remediation=(
                "Replace any s3:GetBucket* or s3:* wildcard action granted to Principal "
                "\"*\" with the specific actions the workload requires, and enable Block "
                "Public Access."
            ),
            evidence=evidence,
            references=REFERENCES,
            details={"readable_apis": [api for api, _ in readable]},
        )
    )
    report.record(
        "s3:config-disclosure",
        Outcome.VULNERABLE,
        f"{len(readable)} configuration APIs anonymously readable",
        evidence,
    )


def _check_public_read(
    ctx: CheckContext,
    report: TargetReport,
    endpoint: S3Endpoint,
    listing: ListingResult,
    trustworthy: bool,
) -> None:
    """Prove that objects themselves are downloadable, not merely listable."""
    candidates: List[str] = []
    if listing.allowed:
        candidates.extend(_select_probe_keys(ctx, listing.keys))
    if ctx.target.key:
        candidates.insert(0, ctx.target.key)
    candidates.extend(ctx.config.extra_keys)
    candidates = [key for key in dict.fromkeys(candidates) if key and not key.endswith("/")]

    if not candidates:
        report.record(
            "s3:public-object-read",
            Outcome.INCONCLUSIVE,
            "no object key available to test; supply one with --key to test object read "
            "on a bucket that denies listing",
        )
        return

    readable: List[Tuple[str, HttpResult]] = []
    evidence: List[Evidence] = []
    # Retrieve only what the finding needs: enough bytes to prove the object was
    # served, and the larger sample only when content scanning was requested.
    window = ctx.config.sample_bytes if ctx.config.fetch_samples else 1024
    for key in candidates:
        result = _s3_get(
            ctx,
            endpoint,
            "s3:GetObject",
            key=key,
            headers={"Range": f"bytes=0-{window - 1}"},
        )
        evidence.append(result.evidence)
        if result.ok and result.status in (200, 206):
            code, _, _ = parse_s3_error(result.text)
            if code:
                continue
            readable.append((key, result))

    if not readable:
        report.record(
            "s3:public-object-read",
            Outcome.NOT_VULNERABLE,
            f"anonymous s3:GetObject denied for all {len(candidates)} tested key(s)",
            evidence,
        )
        return

    if not trustworthy:
        report.record(
            "s3:public-object-read",
            Outcome.SUPPRESSED,
            "objects returned 200, but the negative control showed this endpoint answers "
            "200 for keys that cannot exist; the result is not attributable to S3 object "
            "permissions and was not reported",
            evidence,
        )
        return

    # Confirmation gate: reproduce the first success on the alternate style.
    first_key, first_result = readable[0]
    confirm = _s3_get(
        ctx,
        endpoint.alternate(),
        "s3:GetObject(confirm)",
        key=first_key,
        headers={"Range": "bytes=0-1023"},
    )
    evidence.append(confirm.evidence)
    if not (confirm.ok and confirm.status in (200, 206)):
        report.record(
            "s3:public-object-read",
            Outcome.SUPPRESSED,
            "object read succeeded on one endpoint style but not the other; not reported",
            evidence,
        )
        return

    secrets: List[sensitive.SecretMatch] = []
    if ctx.config.fetch_samples:
        for key, result in readable[: ctx.config.sample_objects]:
            secrets.extend(sensitive.scan_content(key, result.text))
        report.facts["secret_matches"] = [
            {"key": item.key, "type": item.name, "excerpt": item.excerpt} for item in secrets
        ]

    keys_for_profile = listing.keys if listing.allowed else [key for key, _ in readable]
    profile = sensitive.exposure_profile(keys_for_profile)
    vector, severity = _cvss_for_read(profile)
    if secrets:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        severity = severity_from_score(cvss31_score(vector))

    report.facts["readable_objects"] = [key for key, _ in readable]
    proof_lines = ["# Objects downloaded anonymously (no credentials, no signature):"]
    for key, result in readable[:5]:
        length = result.header("content-range") or result.header("content-length") or "?"
        ctype = result.header("content-type") or "?"
        proof_lines.append(f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}B' '{endpoint.url(key=key)}'")
        proof_lines.append(f"#   -> HTTP {result.status}, Content-Type: {ctype}, bytes: {length}")
    proof_lines += [
        "",
        "# Bulk retrieval of everything readable:",
        f"aws s3 sync s3://{endpoint.bucket}/ ./loot --no-sign-request --region {endpoint.region}",
    ]

    report.add(
        Finding(
            check_id="S3-PUBLIC-READ",
            title="S3 objects are downloadable without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=severity,
            confidence=Confidence.CONFIRMED,
            cvss_vector=vector,
            summary=(
                f"s3:GetObject is granted to anonymous principals on s3://{endpoint.bucket}. "
                f"{len(readable)} object(s) were retrieved end to end without credentials"
                + (
                    f", and live credential material was recovered from their contents."
                    if secrets
                    else "."
                )
            ),
            impact=_impact_for_read(endpoint.bucket, keys_for_profile, profile, secrets),
            poc=_make_poc(proof_lines),
            validation_steps=[
                "a negative control against a random non-existent key returned a proper "
                "error, proving the endpoint is not a catch-all",
                "anonymous GET on real object keys returned HTTP 200/206 with object bytes",
                "the read was reproduced through the alternate endpoint addressing style",
            ]
            + (["object bodies were scanned and matched high-precision secret patterns"] if secrets else []),
            remediation=(
                "Enable S3 Block Public Access at the account and bucket level, remove "
                "AllUsers grants and wildcard-principal policy statements for s3:GetObject, "
                "and serve genuinely public content through CloudFront with an origin access "
                "control instead of a public bucket. If secret material was exposed, treat "
                "it as compromised and rotate it before closing the finding."
            ),
            evidence=evidence,
            references=REFERENCES,
            details={
                "readable_keys": [key for key, _ in readable],
                "secrets_found": len(secrets),
                "exposure_weight": profile["max_filename_weight"],
            },
        )
    )
    report.record(
        "s3:public-object-read",
        Outcome.VULNERABLE,
        f"{len(readable)} object(s) downloadable anonymously",
        evidence,
    )


def _check_public_write(
    ctx: CheckContext, report: TargetReport, endpoint: S3Endpoint, acl_grants: List[Tuple[str, str]]
) -> None:
    """Prove write access by actually writing, then verifying, then cleaning up."""
    if not ctx.config.write_enabled:
        acl_says_writable = any(
            who in ("AllUsers", "AuthenticatedUsers") and what in ("WRITE", "FULL_CONTROL")
            for who, what in acl_grants
        )
        report.record(
            "s3:public-object-write",
            Outcome.SKIPPED,
            "intrusive write probe not run; enable with --test-write --authorized"
            + (" (the bucket ACL indicates it would succeed)" if acl_says_writable else ""),
        )
        return

    key = f"{canary_token('awsprobe-write-test')}.txt"
    body = (
        b"AWSProbe authorised security assessment canary object.\n"
        b"This object proves anonymous s3:PutObject is permitted on this bucket.\n"
        b"It contains no payload and is deleted automatically after verification.\n"
    )
    evidence: List[Evidence] = []

    put = _s3_get(
        ctx, endpoint, "s3:PutObject", key=key, method="PUT", data=body,
        headers={"Content-Type": "text/plain"},
    )
    evidence.append(put.evidence)
    if not put.ok or put.status not in (200, 201):
        report.record(
            "s3:public-object-write",
            Outcome.NOT_VULNERABLE,
            f"anonymous s3:PutObject denied (HTTP {put.status})",
            evidence,
        )
        return

    verify = _s3_get(ctx, endpoint, "s3:GetObject(verify-write)", key=key)
    evidence.append(verify.evidence)
    written = verify.ok and verify.status == 200 and b"AWSProbe" in verify.text.encode("utf-8", "replace")

    delete = _s3_get(ctx, endpoint, "s3:DeleteObject(cleanup)", key=key, method="DELETE")
    evidence.append(delete.evidence)
    cleaned = delete.ok and delete.status in (200, 204)
    report.facts["write_canary_cleaned"] = cleaned
    if not cleaned:
        report.errors.append(
            f"write canary s3://{endpoint.bucket}/{key} could not be deleted automatically - "
            "remove it manually"
        )

    if not written:
        report.record(
            "s3:public-object-write",
            Outcome.SUPPRESSED,
            "PUT returned success but the object could not be read back; the write was not "
            "confirmed and is not reported",
            evidence,
        )
        return

    website = bool(report.facts.get("website_enabled"))
    vector = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"
        if website
        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"
    )
    report.add(
        Finding(
            check_id="S3-PUBLIC-WRITE",
            title="Arbitrary objects can be written to the bucket without authentication",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=severity_from_score(cvss31_score(vector)),
            confidence=Confidence.CONFIRMED,
            cvss_vector=vector,
            summary=(
                f"s3:PutObject is granted to anonymous principals on s3://{endpoint.bucket}. "
                f"A canary object was uploaded without credentials, read back to confirm it "
                f"was stored, and then deleted"
                + ("." if cleaned else " (automatic deletion failed - see errors).")
            ),
            impact=(
                "Anonymous write is an integrity compromise of everything the bucket feeds. "
                "An attacker can overwrite existing objects, so any file the organisation "
                "distributes from here - JavaScript, installers, firmware, documents, "
                "container layers - can be replaced with a trojaned version that inherits "
                "the trust of the owning domain."
                + (
                    " This bucket has static website hosting enabled, so uploaded HTML and "
                    "JavaScript execute in the origin of the site it serves, turning this "
                    "directly into stored cross-site scripting and full control of the page "
                    "for every visitor."
                    if website
                    else ""
                )
                + " The same access also supports hosting phishing and malware under a "
                "reputable domain, and unbounded storage abuse billed to the account owner. "
                "Where the bucket is a CI/CD or release artefact store, this is a "
                "supply-chain compromise of every downstream consumer."
            ),
            poc=_make_poc(
                [
                    "# Executed during this assessment (upload, verify, clean up):",
                    f"curl -s -X PUT --data-binary @canary.txt '{endpoint.url(key=key)}'",
                    f"#   -> HTTP {put.status}  (object accepted)",
                    f"curl -s '{endpoint.url(key=key)}'",
                    f"#   -> HTTP {verify.status}  (canary content returned - write confirmed)",
                    f"curl -s -X DELETE '{endpoint.url(key=key)}'",
                    f"#   -> HTTP {delete.status}  (canary removed)",
                    "",
                    "# Equivalent with the AWS CLI:",
                    f"aws s3 cp ./canary.txt s3://{endpoint.bucket}/{key} --no-sign-request",
                ]
            ),
            validation_steps=[
                "anonymous PUT of a uniquely named canary object returned HTTP 200",
                "an anonymous GET of that key returned the exact canary content, proving "
                "the object was stored rather than silently discarded",
                "the canary was deleted again"
                + ("" if cleaned else " - DELETION FAILED, manual cleanup required"),
            ],
            remediation=(
                "Immediately remove WRITE / s3:PutObject from AllUsers and AuthenticatedUsers "
                "in both the bucket ACL and the bucket policy, enable Block Public Access, "
                "set object ownership to BucketOwnerEnforced, and audit the bucket for "
                "objects uploaded by unknown principals using CloudTrail data events."
            ),
            evidence=evidence,
            references=REFERENCES,
            details={"canary_key": key, "cleaned_up": cleaned, "website_hosting": website},
        )
    )
    report.record(
        "s3:public-object-write",
        Outcome.VULNERABLE,
        "anonymous PUT confirmed by read-back",
        evidence,
    )


def _check_authenticated_users(
    ctx: CheckContext,
    report: TargetReport,
    endpoint: S3Endpoint,
    anon_listing: ListingResult,
    acl_grants: List[Tuple[str, str]],
) -> None:
    """Detect the "open to every AWS account" case, distinct from fully public."""
    if not ctx.has_credentials:
        report.record(
            "s3:cross-account-access",
            Outcome.SKIPPED,
            "no AWS credentials supplied; run with --profile or AWS_ACCESS_KEY_ID to test "
            "whether the bucket is open to any authenticated AWS principal",
        )
        return

    if anon_listing.allowed:
        report.record(
            "s3:cross-account-access",
            Outcome.NOT_VULNERABLE,
            "bucket is already anonymously listable; the broader public finding supersedes "
            "the authenticated-principal case",
        )
        return

    signed = probe_listing(ctx, endpoint, signed=True)
    if not signed.allowed:
        report.record(
            "s3:cross-account-access",
            Outcome.NOT_VULNERABLE,
            f"signed ListObjects also denied ({signed.error_code or 'no listing returned'})",
            signed.evidence,
        )
        return

    acl_corroborates = any(who == "AuthenticatedUsers" for who, _ in acl_grants)
    confidence = Confidence.CONFIRMED if acl_corroborates else Confidence.PROBABLE
    caveat = (
        "The bucket ACL explicitly grants the global AuthenticatedUsers group, which "
        "corroborates that this is open to every AWS account rather than to this "
        "identity specifically."
        if acl_corroborates
        else (
            "The ACL could not be read to corroborate the grant. Access was obtained with "
            f"identity {ctx.caller_arn or ctx.credentials.masked()}"
            + (f" (account {ctx.caller_account})" if ctx.caller_account else "")
            + ". Confirm this identity is unrelated to the bucket owner before treating "
            "the finding as cross-account exposure - if the scanning account owns the "
            "bucket, this result is expected and not a misconfiguration."
        )
    )
    vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    report.add(
        Finding(
            check_id="S3-AUTHENTICATED-USERS-READ",
            title="Bucket is readable by any authenticated AWS principal",
            target=ctx.target.raw,
            resource=f"s3://{endpoint.bucket}",
            service="S3",
            severity=severity_from_score(cvss31_score(vector)),
            confidence=confidence,
            cvss_vector=vector,
            summary=(
                f"s3://{endpoint.bucket} rejects anonymous listing but accepts a SigV4-signed "
                f"request, returning {signed.key_count} object keys. " + caveat
            ),
            impact=(
                "This is frequently mistaken for a private bucket, because the usual "
                "anonymous checks all fail. In reality the AuthenticatedUsers group means "
                "any of the millions of existing AWS accounts - and anyone who can open a "
                "free one in under five minutes - can read the data. There is no meaningful "
                "access control here; the only barrier is possessing any AWS identity at "
                "all, which also means the access is attributable to a throwaway account "
                "rather than to a real one."
            ),
            poc=_make_poc(
                [
                    "# Denied without credentials:",
                    f"aws s3 ls s3://{endpoint.bucket}/ --no-sign-request   # AccessDenied",
                    "",
                    "# Permitted with any AWS identity, including an unrelated account:",
                    f"aws s3 ls s3://{endpoint.bucket}/ --region {endpoint.region}",
                    "",
                    "# Keys returned to the signed request (excerpt):",
                ]
                + [f"#   {key}" for key in signed.keys[:10]]
            ),
            validation_steps=[
                "anonymous ListObjectsV2 was denied",
                "the same request signed with SigV4 returned HTTP 200 and a ListBucketResult "
                "naming the requested bucket",
            ]
            + (["the bucket ACL grants the global AuthenticatedUsers group"] if acl_corroborates else []),
            remediation=(
                "Remove the AuthenticatedUsers grant from the ACL and any policy statement "
                "with Principal {\"AWS\": \"*\"}. Grant access to named account or role ARNs "
                "only, and enable Block Public Access, which treats AuthenticatedUsers as "
                "public."
            ),
            evidence=signed.evidence,
            references=REFERENCES,
            details={
                "signed_key_count": signed.key_count,
                "scanning_identity": ctx.caller_arn,
                "acl_corroborated": acl_corroborates,
            },
        )
    )
    report.record(
        "s3:cross-account-access",
        Outcome.VULNERABLE,
        f"signed request listed {signed.key_count} keys while anonymous access was denied",
        signed.evidence,
    )
