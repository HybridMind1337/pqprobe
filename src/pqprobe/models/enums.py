from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class QuantumStatus(str, Enum):
    SAFE = "quantum-safe"
    TRANSITIONAL = "transitional"
    VULNERABLE_HNDL = "vulnerable-hndl"
    VULNERABLE_AUTH = "vulnerable-auth"
    BROKEN = "classically-broken"
    UNKNOWN = "unknown"


class AssetKind(str, Enum):
    KEY_EXCHANGE = "key-exchange"
    CIPHER = "cipher"
    MAC = "mac"
    SIGNATURE = "signature"
    PUBLIC_KEY = "public-key"
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    VPN_TUNNEL = "vpn-tunnel"


class TargetType(str, Enum):
    TLS = "tls"
    SSH = "ssh"
    HOST = "host"
