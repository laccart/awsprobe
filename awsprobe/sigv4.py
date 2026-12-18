"""Minimal AWS SigV4 request signer (standard library only).

Credentialed probing exists for one reason: separating an ACL grant to
AllUsers (anyone on the internet) from a grant to AuthenticatedUsers (any one
of the millions of existing AWS accounts). Both are serious, but they are
different findings with different exploitation stories, and reporting one as
the other is exactly the kind of false positive that destroys a report.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple
from urllib.parse import quote, urlparse

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


@dataclass
class Credentials:
    access_key: str
    secret_key: str
    session_token: Optional[str] = None
    source: str = "unknown"

    @classmethod
    def from_environment(cls) -> Optional["Credentials"]:
        access = os.environ.get("AWS_ACCESS_KEY_ID")
        secret = os.environ.get("AWS_SECRET_ACCESS_KEY")
        if access and secret:
            return cls(access, secret, os.environ.get("AWS_SESSION_TOKEN"), "environment")
        return None

    @classmethod
    def from_profile(cls, profile: str) -> Optional["Credentials"]:
        """Read a profile from the shared credentials file without boto3."""
        import configparser

        path = os.environ.get(
            "AWS_SHARED_CREDENTIALS_FILE",
            os.path.join(os.path.expanduser("~"), ".aws", "credentials"),
        )
        if not os.path.exists(path):
            return None
        parser = configparser.ConfigParser()
        parser.read(path)
        if profile not in parser:
            return None
        section = parser[profile]
        access = section.get("aws_access_key_id")
        secret = section.get("aws_secret_access_key")
        if not access or not secret:
            return None
        return cls(access, secret, section.get("aws_session_token"), f"profile:{profile}")

    def masked(self) -> str:
        if len(self.access_key) < 8:
            return "****"
        return f"{self.access_key[:4]}...{self.access_key[-4:]}"


def _sign(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _canonical_uri(path: str) -> str:
    if not path or path == "/":
        return "/"
    # S3 leaves the object key intact apart from RFC3986 escaping per segment.
    return "/" + "/".join(quote(segment, safe="~-._") for segment in path.split("/")[1:])


def _canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = []
    for item in query.split("&"):
        key, _, value = item.partition("=")
        pairs.append((quote(key, safe="~-._"), quote(value, safe="~-._")))
    pairs.sort()
    return "&".join(f"{key}={value}" for key, value in pairs)


def sign_request(
    credentials: Credentials,
    method: str,
    url: str,
    region: str,
    service: str = "s3",
    headers: Optional[Dict[str, str]] = None,
    payload: bytes = b"",
    now: Optional[datetime.datetime] = None,
) -> Dict[str, str]:
    """Return the headers needed to authenticate `method url` with SigV4."""
    parsed = urlparse(url)
    headers = dict(headers or {})
    now = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")

    payload_hash = hashlib.sha256(payload).hexdigest() if payload else EMPTY_SHA256

    headers["Host"] = parsed.netloc
    headers["x-amz-date"] = amz_date
    headers["x-amz-content-sha256"] = payload_hash
    if credentials.session_token:
        headers["x-amz-security-token"] = credentials.session_token

    lowered = {name.lower(): " ".join(str(value).split()) for name, value in headers.items()}
    signed_names = sorted(lowered)
    canonical_headers = "".join(f"{name}:{lowered[name]}\n" for name in signed_names)
    signed_headers = ";".join(signed_names)

    canonical_request = "\n".join(
        [
            method.upper(),
            _canonical_uri(parsed.path),
            _canonical_query(parsed.query),
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    key = _sign(f"AWS4{credentials.secret_key}".encode("utf-8"), datestamp)
    key = _sign(key, region)
    key = _sign(key, service)
    signing_key = _sign(key, "aws4_request")
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={credentials.access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


def caller_identity(client, credentials: Credentials) -> Tuple[Optional[str], Optional[str]]:
    """Resolve (account_id, arn) via sts:GetCallerIdentity. Best effort."""
    url = "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
    signed = sign_request(credentials, "GET", url, "us-east-1", service="sts")
    result = client.request("GET", url, "sts:GetCallerIdentity", headers=signed)
    if not result.ok or result.status != 200:
        return None, None
    account = re.search(r"<Account>([^<]+)</Account>", result.text)
    arn = re.search(r"<Arn>([^<]+)</Arn>", result.text)
    return (account.group(1) if account else None, arn.group(1) if arn else None)
