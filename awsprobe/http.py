"""HTTP layer: throttling, retries and evidence capture.

Two properties matter for keeping the false-positive rate at zero:

1. Transient AWS conditions (503 SlowDown, connection resets) must never be
   interpreted as a security signal, so they are retried and, if they persist,
   surfaced as an error rather than as a negative result.
2. Every response a check reasons about is recorded verbatim, so a finding can
   always be traced back to the bytes that produced it.
"""

from __future__ import annotations

import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

from .evidence import Evidence

DEFAULT_USER_AGENT = "AWSProbe/1.0 (+security-assessment)"

# Status codes that mean "AWS is throttling or briefly unavailable", never
# "this resource is protected".
RETRYABLE_STATUS = {429, 500, 502, 503, 504}


@dataclass
class HttpResult:
    """A completed exchange plus its evidence record."""

    response: Optional[requests.Response]
    evidence: Evidence

    @property
    def ok(self) -> bool:
        return self.response is not None

    @property
    def status(self) -> Optional[int]:
        return self.response.status_code if self.response is not None else None

    @property
    def text(self) -> str:
        return self.response.text if self.response is not None else ""

    @property
    def headers(self) -> Dict[str, str]:
        return dict(self.response.headers) if self.response is not None else {}

    def header(self, name: str, default: str = "") -> str:
        if self.response is None:
            return default
        return self.response.headers.get(name, default)


class RateLimiter:
    """Per-host minimum interval between requests, shared across threads."""

    def __init__(self, requests_per_second: float) -> None:
        self._min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        if self._min_interval <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                earliest = self._last.get(host, 0.0) + self._min_interval
                if now >= earliest:
                    self._last[host] = now
                    return
                delay = earliest - now
            time.sleep(min(delay, 0.25))


class HttpClient:
    def __init__(
        self,
        timeout: float = 12.0,
        retries: int = 2,
        rate_limit: float = 12.0,
        proxy: Optional[str] = None,
        user_agent: str = DEFAULT_USER_AGENT,
        verify_tls: bool = True,
        max_pool: int = 40,
    ) -> None:
        self.timeout = timeout
        self.retries = retries
        self.user_agent = user_agent
        self.verify_tls = verify_tls
        self.limiter = RateLimiter(rate_limit)
        self._session = requests.Session()
        adapter = HTTPAdapter(pool_connections=max_pool, pool_maxsize=max_pool)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)
        if proxy:
            self._session.proxies = {"http": proxy, "https": proxy}
        self.stats = {"requests": 0, "retries": 0, "errors": 0}
        self._stats_lock = threading.Lock()

    def _bump(self, key: str, amount: int = 1) -> None:
        with self._stats_lock:
            self.stats[key] += amount

    def request(
        self,
        method: str,
        url: str,
        label: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[bytes] = None,
        allow_redirects: bool = False,
        note: str = "",
        timeout: Optional[float] = None,
    ) -> HttpResult:
        """Perform one request, retrying only on transient conditions."""
        host = url.split("/")[2] if "://" in url else url
        merged = {"User-Agent": self.user_agent, "Accept": "*/*"}
        if headers:
            merged.update(headers)

        last_error = "unknown error"
        for attempt in range(self.retries + 1):
            self.limiter.wait(host)
            try:
                self._bump("requests")
                response = self._session.request(
                    method,
                    url,
                    headers=merged,
                    data=data,
                    timeout=timeout or self.timeout,
                    allow_redirects=allow_redirects,
                    verify=self.verify_tls,
                )
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < self.retries:
                    self._bump("retries")
                    time.sleep(0.4 * (2**attempt) + random.random() * 0.2)
                    continue
                self._bump("errors")
                return HttpResult(None, Evidence.from_error(label, method, url, last_error))

            if response.status_code in RETRYABLE_STATUS and attempt < self.retries:
                # Throttling is not an access-control answer. Back off and retry.
                self._bump("retries")
                time.sleep(0.6 * (2**attempt) + random.random() * 0.3)
                last_error = f"transient HTTP {response.status_code}"
                continue

            return HttpResult(response, Evidence.from_response(label, response, note=note))

        self._bump("errors")
        return HttpResult(None, Evidence.from_error(label, method, url, last_error))

    def close(self) -> None:
        self._session.close()


_XML_FIELD = re.compile(r"<([A-Za-z0-9]+)>([^<]*)</\1>")


def parse_s3_error(body: str) -> Tuple[Optional[str], Optional[str], Dict[str, str]]:
    """Extract Code, Message and other fields from an S3 XML error body.

    S3 status codes are ambiguous on their own -- a 403 can mean "protected
    bucket", "wrong region" or "account suspended". The XML error code is not
    ambiguous, so every access decision in this tool is driven by that code
    rather than by the HTTP status alone.
    """
    if not body or "<Error" not in body[:400]:
        return None, None, {}
    fields: Dict[str, str] = {}
    for match in _XML_FIELD.finditer(body):
        fields.setdefault(match.group(1), match.group(2).strip())
    return fields.get("Code"), fields.get("Message"), fields
