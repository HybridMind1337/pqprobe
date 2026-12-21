from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from pqprobe.models.crypto import CryptoAsset, Finding
from pqprobe.models.enums import Severity, TargetType


@dataclass(slots=True)
class TargetResult:
    target: str
    target_type: TargetType
    score: int = 100
    grade: str = "A"
    pqc_ready: bool = False
    assets: list[CryptoAsset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "target_type": self.target_type.value,
            "score": self.score,
            "grade": self.grade,
            "pqc_ready": self.pqc_ready,
            "error": self.error,
            "metadata": self.metadata,
            "assets": [a.to_dict() for a in self.assets],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class ScanReport:
    tool_version: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    results: list[TargetResult] = field(default_factory=list)

    @property
    def overall_score(self) -> int:
        valid = [r.score for r in self.results if r.error is None]
        return round(sum(valid) / len(valid)) if valid else 0

    @property
    def max_severity(self) -> Severity:
        if not self.results:
            return Severity.INFO
        return max((r.max_severity for r in self.results), key=lambda s: s.rank)

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for res in self.results:
            for finding in res.findings:
                counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "pqprobe",
            "version": self.tool_version,
            "generated_at": self.generated_at,
            "overall_score": self.overall_score,
            "severity_counts": self.severity_counts(),
            "results": [r.to_dict() for r in self.results],
        }


@dataclass(slots=True)
class ComplianceCheck:
    framework: str
    control: str
    status: str  # PASS | WARN | FAIL
    deadline: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "control": self.control,
            "status": self.status,
            "deadline": self.deadline,
            "summary": self.summary,
        }


@dataclass(slots=True)
class DiffEntry:
    fingerprint: str
    rule_id: str
    severity: str
    location: str
    title: str
    algorithm: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "location": self.location,
            "title": self.title,
            "algorithm": self.algorithm,
        }


@dataclass(slots=True)
class DiffSummary:
    baseline_score: int
    current_score: int
    score_delta: int
    resolved: list[DiffEntry] = field(default_factory=list)
    introduced: list[DiffEntry] = field(default_factory=list)
    unchanged_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_score": self.baseline_score,
            "current_score": self.current_score,
            "score_delta": self.score_delta,
            "unchanged_count": self.unchanged_count,
            "resolved": [e.to_dict() for e in self.resolved],
            "introduced": [e.to_dict() for e in self.introduced],
        }
