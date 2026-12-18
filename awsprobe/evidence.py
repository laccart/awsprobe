"""Evidence capture: raw request/response pairs backing every finding."""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Response headers worth keeping. Everything else is dropped so reports stay
# readable and no session/cookie material is written to disk.
INTERESTING_RESPONSE_HEADERS = (
    "server",
    "date",
    "content-type",
    "content-length",
    "content-range",
    "etag",
    "last-modified",
    "location",
    "x-amz-request-id",
    "x-amz-id-2",
    "x-amz-bucket-region",
    "x-amz-version-id",
    "x-amz-server-side-encryption",
    "x-amz-storage-class",
    "x-amz-cf-id",
    "x-amz-cf-pop",
    "x-amzn-requestid",
    "x-amzn-errortype",
    "x-amzn-trace-id",
    "x-cache",
    "via",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "www-authenticate",
    "strict-transport-security",
)

MAX_BODY_SNIPPET = 2500


def _redact(headers: Dict[str, str]) -> Dict[str, str]:
    """Never persist credential material picked up from signed requests."""
    out = {}
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in ("authorization", "x-amz-security-token", "cookie", "set-cookie"):
            out[key] = "<redacted>"
        else:
            out[key] = value
    return out


@dataclass
class Evidence:
    """One request/response exchange, stored verbatim enough to be replayed."""

    label: str
    method: str
    url: str
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    status: Optional[int] = None
    reason: str = ""
    response_headers: Dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    body_truncated: bool = False
    # Kinds of credential material scrubbed from this record before storage.
    redacted: List[str] = field(default_factory=list)
    elapsed_ms: Optional[int] = None
    error: Optional[str] = None
    note: str = ""

    @classmethod
    def from_response(cls, label: str, response, note: str = "") -> "Evidence":
        request = response.request
        headers = {
            key: value
            for key, value in response.headers.items()
            if key.lower() in INTERESTING_RESPONSE_HEADERS
        }
        text = response.text or ""
        truncated = len(text) > MAX_BODY_SNIPPET
        snippet = text[:MAX_BODY_SNIPPET]

        # Response bodies reach the JSON, Markdown and HTML reports verbatim.
        # When object sampling is enabled those bodies are file contents, so any
        # credential in them is scrubbed before it is ever written to disk.
        from .data.sensitive import redact_secrets

        snippet, redacted_kinds = redact_secrets(snippet)

        body = request.body
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        if body:
            body, request_redactions = redact_secrets(body)
            redacted_kinds = sorted(set(redacted_kinds) | set(request_redactions))

        return cls(
            label=label,
            method=request.method,
            url=request.url,
            request_headers=_redact(dict(request.headers)),
            request_body=body,
            status=response.status_code,
            reason=response.reason or "",
            response_headers=headers,
            body_snippet=snippet,
            body_truncated=truncated,
            redacted=redacted_kinds,
            elapsed_ms=int(response.elapsed.total_seconds() * 1000)
            if response.elapsed is not None
            else None,
            note=note,
        )

    @classmethod
    def from_error(cls, label: str, method: str, url: str, error: str) -> "Evidence":
        return cls(label=label, method=method, url=url, error=error)

    def curl(self) -> str:
        """A copy-pasteable curl command that reproduces this exchange."""
        parts = ["curl", "-sSi", "-X", self.method]
        for key, value in self.request_headers.items():
            lowered = key.lower()
            # requests adds these automatically; replaying them adds noise.
            if lowered in ("accept-encoding", "connection", "content-length", "accept"):
                continue
            parts += ["-H", f"{key}: {value}"]
        if self.request_body:
            parts += ["--data-binary", self.request_body]
        parts.append(self.url)
        return " ".join(shlex.quote(part) for part in parts)

    def status_line(self) -> str:
        if self.error:
            return f"ERROR {self.error}"
        return f"HTTP {self.status} {self.reason}".strip()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "label": self.label,
            "note": self.note,
            "request": {
                "method": self.method,
                "url": self.url,
                "headers": self.request_headers,
                "body": self.request_body,
            },
            "response": {
                "status": self.status,
                "reason": self.reason,
                "headers": self.response_headers,
                "body_snippet": self.body_snippet,
                "body_truncated": self.body_truncated,
                "redacted": self.redacted,
                "elapsed_ms": self.elapsed_ms,
                "error": self.error,
            },
            "curl": self.curl(),
        }


def evidence_list_to_dict(items: List[Evidence]) -> List[Dict[str, Any]]:
    return [item.to_dict() for item in items]
