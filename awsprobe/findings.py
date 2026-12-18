"""Finding model, severity/confidence taxonomy and CVSS 3.1 scoring."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from .evidence import Evidence, evidence_list_to_dict


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}[self.value]


class Confidence(str, Enum):
    # The misconfiguration was exercised end to end and the result reproduced.
    CONFIRMED = "CONFIRMED"
    # Strong signal, but one confirmation step could not be completed.
    PROBABLE = "PROBABLE"
    # Context only. Never a vulnerability claim.
    INFORMATIONAL = "INFORMATIONAL"

    @property
    def rank(self) -> int:
        return {"CONFIRMED": 2, "PROBABLE": 1, "INFORMATIONAL": 0}[self.value]


# CVSS 3.1 base metric weights.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    integer = int(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (int(integer / 10000) + 1) / 10.0


def cvss31_score(vector: str) -> float:
    """Compute the CVSS 3.1 base score for a `CVSS:3.1/...` vector string."""
    metrics = {}
    for part in vector.split("/")[1:]:
        key, _, value = part.partition(":")
        metrics[key] = value

    scope_changed = metrics.get("S", "U") == "C"
    conf, integ, avail = (
        _CIA[metrics["C"]],
        _CIA[metrics["I"]],
        _CIA[metrics["A"]],
    )
    iss = 1 - ((1 - conf) * (1 - integ) * (1 - avail))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * pow(iss - 0.02, 15)
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    pr_table = _PR_C if scope_changed else _PR_U
    exploitability = (
        8.22
        * _AV[metrics["AV"]]
        * _AC[metrics["AC"]]
        * pr_table[metrics["PR"]]
        * _UI[metrics["UI"]]
    )
    raw = impact + exploitability
    if scope_changed:
        raw *= 1.08
    return _roundup(min(raw, 10.0))


def severity_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


@dataclass
class Finding:
    """A single validated misconfiguration."""

    check_id: str
    title: str
    target: str
    resource: str
    service: str
    severity: Severity
    confidence: Confidence
    summary: str
    impact: str
    poc: str
    remediation: str
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    evidence: List[Evidence] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    validation_steps: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Invariant: when a CVSS vector is supplied it is the single source of
        # truth for severity. A report that shows "LOW" next to a 5.3 score
        # undermines every other number in it, so the two can never disagree.
        # Findings whose severity is an editorial judgement rather than a
        # scored impact simply carry no vector.
        if self.cvss_vector:
            self.cvss_score = cvss31_score(self.cvss_vector)
            self.severity = severity_from_score(self.cvss_score)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.check_id}|{self.resource}|{self.target}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.fingerprint,
            "check_id": self.check_id,
            "title": self.title,
            "target": self.target,
            "resource": self.resource,
            "service": self.service,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "cvss": {"vector": self.cvss_vector, "score": self.cvss_score},
            "summary": self.summary,
            "impact": self.impact,
            "proof_of_concept": self.poc,
            "validation_steps": self.validation_steps,
            "remediation": self.remediation,
            "references": self.references,
            "details": self.details,
            "evidence": evidence_list_to_dict(self.evidence),
        }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Most severe, most certain findings first."""
    return sorted(
        findings,
        key=lambda f: (
            -f.severity.rank,
            -(f.cvss_score or 0.0),
            -f.confidence.rank,
            f.resource,
            f.check_id,
        ),
    )
