"""Parsing of AWS addresses into typed targets.

Accepted input forms (all of these count as a single "AWS address"):

  Virtual-hosted S3    https://bucket.s3.amazonaws.com
                       https://bucket.s3.eu-west-1.amazonaws.com
                       https://bucket.s3.dualstack.us-east-2.amazonaws.com
                       bucket.s3-eu-west-1.amazonaws.com
  Path-style S3        https://s3.amazonaws.com/bucket
                       https://s3-us-west-2.amazonaws.com/bucket/key.txt
  S3 website endpoint  http://bucket.s3-website-us-east-1.amazonaws.com
                       bucket.s3-website.eu-central-1.amazonaws.com
  S3 URI / ARN         s3://bucket/prefix        arn:aws:s3:::bucket/key
  CloudFront           https://d1234abcd.cloudfront.net
  API Gateway          https://abc123.execute-api.us-east-1.amazonaws.com/prod
  Lambda function URL  https://xyz.lambda-url.eu-west-1.on.aws
  ELB / ALB            https://name-123.us-east-1.elb.amazonaws.com
  Bare bucket name     my-company-backups
  Custom domain        assets.example.com  (service resolved by fingerprint)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional
from urllib.parse import urlparse

DEFAULT_REGION = "us-east-1"

# https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
BUCKET_NAME_RE = re.compile(r"^(?!(\d{1,3}\.){3}\d{1,3}$)[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")

_REGION = r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d"

_S3_WEBSITE_HOST = re.compile(
    r"^(?P<bucket>.+?)\.s3-website[.-](?P<region>" + _REGION + r")\.amazonaws\.com$", re.I
)
_S3_VHOST = re.compile(
    r"^(?P<bucket>.+?)\.s3"
    r"(?:[.-](?:dualstack\.)?(?P<region>" + _REGION + r"))?"
    r"(?:\.dualstack)?"
    r"\.amazonaws\.com$",
    re.I,
)
_S3_PATH_HOST = re.compile(
    r"^s3(?:[.-](?:dualstack\.)?(?P<region>" + _REGION + r"))?\.amazonaws\.com$", re.I
)
_S3_ACCESSPOINT = re.compile(
    r"^(?P<name>[a-z0-9-]+)-(?P<account>\d{12})\.s3-accesspoint\."
    r"(?P<region>[a-z0-9-]+)\.amazonaws\.com$",
    re.I,
)
_CLOUDFRONT = re.compile(r"^(?P<dist>[a-z0-9]+)\.cloudfront\.net$", re.I)
_APIGW = re.compile(
    r"^(?P<api_id>[a-z0-9]+)\.execute-api\.(?P<region>[a-z0-9-]+)\.amazonaws\.com$", re.I
)
_LAMBDA_URL = re.compile(
    r"^(?P<fn_id>[a-z0-9]+)\.lambda-url\.(?P<region>[a-z0-9-]+)\.on\.aws$", re.I
)
_ELB = re.compile(r"^(?P<name>.+)\.(?P<region>[a-z0-9-]+)\.elb\.amazonaws\.com$", re.I)
_RDS = re.compile(r"^(?P<name>.+)\.(?P<region>[a-z0-9-]+)\.rds\.amazonaws\.com$", re.I)
_BEANSTALK = re.compile(
    r"^(?P<name>.+)\.(?P<region>[a-z0-9-]+)\.elasticbeanstalk\.com$", re.I
)
_ARN = re.compile(r"^arn:aws[a-z-]*:s3:::(?P<bucket>[^/]+)(?:/(?P<key>.*))?$", re.I)
# Cognito identity pool ids are region-prefixed UUIDs and are shipped inside
# every client that uses them, so they are routinely recoverable from a page or
# an app bundle and are a valid scanner input.
_COGNITO_POOL = re.compile(
    r"^(?P<region>" + _REGION + r"):"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.I,
)
_ACCOUNT_LITERAL = re.compile(r"^(aws:account|aws-account|account)$", re.I)
_ACCOUNT_ARN = re.compile(r"^arn:aws[a-z-]*:iam::(?P<account>\d{12}):root$", re.I)

_AWS_SUFFIXES = (".amazonaws.com", ".on.aws", ".cloudfront.net", ".elasticbeanstalk.com")

# RFC 1123 host label, plus a bare IPv4 address. Anything else is not a
# reachable address, and probing it only produces DNS errors dressed up as
# test results.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$",
    re.I,
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def looks_like_hostname(value: str) -> bool:
    """True when the value can actually be resolved and connected to."""
    if not value or len(value) > 253:
        return False
    if _IPV4_RE.match(value):
        return all(0 <= int(part) <= 255 for part in value.split("."))
    return bool(_HOSTNAME_RE.match(value))


class TargetKind(str, Enum):
    S3_BUCKET = "s3-bucket"
    S3_ACCESS_POINT = "s3-access-point"
    CLOUDFRONT = "cloudfront"
    API_GATEWAY = "api-gateway"
    LAMBDA_URL = "lambda-url"
    ELB = "elb"
    RDS = "rds"
    ELASTIC_BEANSTALK = "elastic-beanstalk"
    COGNITO_IDENTITY_POOL = "cognito-identity-pool"
    AWS_ACCOUNT = "aws-account"
    SSRF_ENDPOINT = "ssrf-endpoint"
    UNKNOWN_HTTP = "unknown-http"


@dataclass
class Target:
    """One parsed AWS address plus everything the checks need to probe it."""

    raw: str
    kind: TargetKind
    host: str = ""
    scheme: str = "https"
    path: str = "/"
    bucket: Optional[str] = None
    key: Optional[str] = None
    region: Optional[str] = None
    api_id: Optional[str] = None
    distribution: Optional[str] = None
    account_id: Optional[str] = None
    identity_pool_id: Optional[str] = None
    is_custom_domain: bool = False
    is_website_endpoint: bool = False
    # True when the bucket name came from the address itself or from an
    # authoritative AWS response, False when it was inferred from a hostname.
    # A takeover finding is only ever raised for an authoritative name; an
    # inferred one that turns out not to exist means the guess was wrong, not
    # that a bucket is claimable.
    bucket_name_is_authoritative: bool = True
    notes: List[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        if self.bucket:
            return "s3://" + self.bucket
        return self.host or self.raw

    @property
    def effective_region(self) -> str:
        return self.region or DEFAULT_REGION

    def base_url(self) -> str:
        return self.scheme + "://" + self.host


def looks_like_bucket_name(value: str) -> bool:
    """True only for a bare bucket name, never for something host-shaped.

    A dotted string is far more likely to be a hostname than a bucket name, so
    it is routed to HTTP fingerprinting instead. Guessing wrong here would
    manufacture a phantom "bucket does not exist" result.
    """
    if "/" in value or ":" in value or "." in value:
        return False
    if not 3 <= len(value) <= 63:
        return False
    return bool(BUCKET_NAME_RE.match(value))


def parse_target(raw: str) -> Optional[Target]:
    """Turn one line of user input into a Target, or None if unusable."""
    raw = raw.strip().strip(",").strip()
    if not raw or raw.startswith("#"):
        return None

    if _ACCOUNT_LITERAL.match(raw):
        return Target(raw=raw, kind=TargetKind.AWS_ACCOUNT, host="aws-account")

    account_arn = _ACCOUNT_ARN.match(raw)
    if account_arn:
        return Target(
            raw=raw,
            kind=TargetKind.AWS_ACCOUNT,
            host="aws-account",
            account_id=account_arn.group("account"),
        )

    pool = _COGNITO_POOL.match(raw)
    if pool:
        return Target(
            raw=raw,
            kind=TargetKind.COGNITO_IDENTITY_POOL,
            host=f"cognito-identity.{pool.group('region').lower()}.amazonaws.com",
            region=pool.group("region").lower(),
            identity_pool_id=raw,
        )

    arn = _ARN.match(raw)
    if arn:
        bucket = arn.group("bucket")
        return Target(
            raw=raw,
            kind=TargetKind.S3_BUCKET,
            bucket=bucket,
            key=arn.group("key") or None,
            host=bucket + ".s3.amazonaws.com",
        )

    if raw.lower().startswith("s3://"):
        bucket, _, key = raw[5:].partition("/")
        if not bucket:
            return None
        return Target(
            raw=raw,
            kind=TargetKind.S3_BUCKET,
            bucket=bucket,
            key=key or None,
            host=bucket + ".s3.amazonaws.com",
        )

    if looks_like_bucket_name(raw):
        return Target(
            raw=raw,
            kind=TargetKind.S3_BUCKET,
            bucket=raw,
            host=raw + ".s3.amazonaws.com",
        )

    parsed = urlparse(raw if "://" in raw else "https://" + raw)
    host = (parsed.hostname or "").lower()
    if not host or not looks_like_hostname(host):
        return None
    scheme = parsed.scheme or "https"
    path = parsed.path or "/"

    website = _S3_WEBSITE_HOST.match(host)
    if website:
        target = Target(
            raw=raw,
            kind=TargetKind.S3_BUCKET,
            host=host,
            scheme=scheme,
            path=path,
            bucket=website.group("bucket"),
            region=website.group("region").lower(),
            is_website_endpoint=True,
        )
        target.notes.append("input was an S3 static website endpoint")
        return target

    access_point = _S3_ACCESSPOINT.match(host)
    if access_point:
        return Target(
            raw=raw,
            kind=TargetKind.S3_ACCESS_POINT,
            host=host,
            scheme=scheme,
            path=path,
            region=access_point.group("region").lower(),
            account_id=access_point.group("account"),
        )

    path_host = _S3_PATH_HOST.match(host)
    if path_host:
        segments = [segment for segment in path.split("/") if segment]
        if not segments:
            return None
        return Target(
            raw=raw,
            kind=TargetKind.S3_BUCKET,
            host=host,
            scheme=scheme,
            path=path,
            bucket=segments[0],
            key="/".join(segments[1:]) or None,
            region=(path_host.group("region") or "").lower() or None,
        )

    vhost = _S3_VHOST.match(host)
    if vhost:
        return Target(
            raw=raw,
            kind=TargetKind.S3_BUCKET,
            host=host,
            scheme=scheme,
            path=path,
            bucket=vhost.group("bucket"),
            key=path.lstrip("/") or None,
            region=(vhost.group("region") or "").lower() or None,
        )

    simple_matchers = (
        (_CLOUDFRONT, TargetKind.CLOUDFRONT, "dist", "distribution"),
        (_APIGW, TargetKind.API_GATEWAY, "api_id", "api_id"),
        (_LAMBDA_URL, TargetKind.LAMBDA_URL, "fn_id", "api_id"),
        (_ELB, TargetKind.ELB, None, None),
        (_RDS, TargetKind.RDS, None, None),
        (_BEANSTALK, TargetKind.ELASTIC_BEANSTALK, None, None),
    )
    for pattern, kind, group_name, attribute in simple_matchers:
        match = pattern.match(host)
        if not match:
            continue
        region = match.groupdict().get("region")
        target = Target(
            raw=raw,
            kind=kind,
            host=host,
            scheme=scheme,
            path=path,
            region=region.lower() if region else None,
        )
        if group_name and attribute:
            setattr(target, attribute, match.group(group_name))
        return target

    target = Target(
        raw=raw,
        kind=TargetKind.UNKNOWN_HTTP,
        host=host,
        scheme=scheme,
        path=path,
        is_custom_domain=not host.endswith(_AWS_SUFFIXES),
    )
    target.notes.append("service resolved at runtime from the response fingerprint")
    return target


def load_targets(values: List[str]) -> List[Target]:
    """Parse many raw inputs, de-duplicating equivalent addresses."""
    targets: List[Target] = []
    seen = set()
    for value in values:
        target = parse_target(value)
        if target is None:
            continue
        identity = (target.kind.value, target.bucket or target.host, target.key or "")
        if identity in seen:
            continue
        seen.add(identity)
        targets.append(target)
    return targets
