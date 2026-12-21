from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pqprobe.models.enums import AssetKind, QuantumStatus, Severity


@dataclass(frozen=True, slots=True)
class AlgorithmMeta:
    name: str
    family: str
    primitive: str
    status: QuantumStatus
    nist_level: int = 0
    oid: str | None = None
    standard: str | None = None
    sunset_year: int | None = None
    notes: str = ""


@dataclass(slots=True)
class CryptoAsset:
    name: str
    kind: AssetKind
    location: str
    status: QuantumStatus
    family: str = "unknown"
    primitive: str = "other"
    key_bits: int | None = None
    nist_level: int = 0
    oid: str | None = None
    standard: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind.value,
            "location": self.location,
            "status": self.status.value,
            "family": self.family,
            "primitive": self.primitive,
            "key_bits": self.key_bits,
            "nist_level": self.nist_level,
            "oid": self.oid,
            "standard": self.standard,
            "details": self.details,
        }


@dataclass(slots=True)
class Remediation:
    summary: str
    snippet: str = ""
    reference: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "snippet": self.snippet,
            "reference": self.reference,
        }


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    status: QuantumStatus
    location: str
    description: str
    algorithm: str = ""
    hndl_risk: bool = False
    sunset_year: int | None = None
    remediation: Remediation | None = None

    @property
    def fingerprint(self) -> str:
        return f"{self.rule_id}|{self.location}|{self.algorithm}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "location": self.location,
            "description": self.description,
            "algorithm": self.algorithm,
            "hndl_risk": self.hndl_risk,
            "sunset_year": self.sunset_year,
            "remediation": self.remediation.to_dict() if self.remediation else None,
        }
