"""Shared plumbing for checks: configuration, probe bookkeeping, XML helpers.

Every probe records an explicit outcome, including the negative ones. That
record is what lets the report state "this was tested and is not exploitable"
rather than staying silent, and it is also where suppressed candidate findings
are documented, so a reader can audit why something was not reported.
"""

from __future__ import annotations

import re
import uuid
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from ..evidence import Evidence
from ..findings import Finding
from ..http import HttpClient
from ..sigv4 import Credentials
from ..targets import Target


class Outcome(str, Enum):
    VULNERABLE = "vulnerable"
    NOT_VULNERABLE = "not-vulnerable"
    INCONCLUSIVE = "inconclusive"
    SUPPRESSED = "suppressed"  # candidate signal rejected by a validation gate
    SKIPPED = "skipped"
    ERROR = "error"


@dataclass
class ProbeRecord:
    """What a single probe tested and what it concluded."""

    probe: str
    outcome: Outcome
    detail: str = ""
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"probe": self.probe, "outcome": self.outcome.value, "detail": self.detail}


@dataclass
class ScanConfig:
    max_keys: int = 100
    sample_objects: int = 5
    fetch_samples: bool = False
    test_write: bool = False
    authorized: bool = False
    extra_keys: List[str] = field(default_factory=list)
    deep: bool = False
    sample_bytes: int = 65536
    # Credentialed account assessment.
    assess_account: bool = False
    regions: List[str] = field(default_factory=list)
    all_regions: bool = False
    # Per-service cap on how many resources get an individual follow-up call,
    # so a large account does not turn into thousands of API requests.
    max_resources: int = 60
    ssrf_url: Optional[str] = None

    @property
    def write_enabled(self) -> bool:
        # Intrusive probes require both the feature flag and the authorisation
        # acknowledgement. Neither alone is enough.
        return self.test_write and self.authorized


@dataclass
class CheckContext:
    client: HttpClient
    config: ScanConfig
    target: Target
    credentials: Optional[Credentials] = None
    caller_account: Optional[str] = None
    caller_arn: Optional[str] = None

    @property
    def has_credentials(self) -> bool:
        return self.credentials is not None


@dataclass
class TargetReport:
    """Everything learned about a single AWS address."""

    target: Target
    service: str = ""
    resource: str = ""
    findings: List[Finding] = field(default_factory=list)
    probes: List[ProbeRecord] = field(default_factory=list)
    facts: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def record(
        self,
        probe: str,
        outcome: Outcome,
        detail: str = "",
        evidence: Optional[List[Evidence]] = None,
    ) -> ProbeRecord:
        entry = ProbeRecord(probe, outcome, detail, evidence or [])
        self.probes.append(entry)
        return entry

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target.raw,
            "resource": self.resource or self.target.label,
            "service": self.service or self.target.kind.value,
            "region": self.target.region,
            "facts": self.facts,
            "findings": [finding.to_dict() for finding in self.findings],
            "probes": [probe.to_dict() for probe in self.probes],
            "errors": self.errors,
        }


_NS = re.compile(r"^\{[^}]+\}")


def parse_xml(body: str) -> Optional[ElementTree.Element]:
    """Parse an S3 XML document, stripping namespaces for easier traversal."""
    if not body or "<" not in body:
        return None
    try:
        root = ElementTree.fromstring(body.encode("utf-8", "replace"))
    except ElementTree.ParseError:
        return None
    for element in root.iter():
        element.tag = _NS.sub("", element.tag)
    return root


def xml_text(root: Optional[ElementTree.Element], path: str) -> Optional[str]:
    if root is None:
        return None
    node = root.find(path)
    return node.text if node is not None and node.text else None


def canary_token(prefix: str = "awsprobe") -> str:
    """A unique, obviously-synthetic identifier used for write and CORS probes."""
    return f"{prefix}-{uuid.uuid4().hex[:16]}"
