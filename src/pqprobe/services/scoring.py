from __future__ import annotations

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity
from pqprobe.models.report import TargetResult
from pqprobe.utils.asn1 import ParsedCertificate
from pqprobe.utils.registry import classify_public_key, classify_signature_oid

_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}

_MAX_PENALTY_PER_RULE: dict[Severity, int] = {
    Severity.CRITICAL: 45,
    Severity.HIGH: 35,
    Severity.MEDIUM: 20,
    Severity.LOW: 10,
    Severity.INFO: 0,
}


def compute_score(findings: list[Finding], pqc_kex_present: bool) -> tuple[int, str]:
    by_rule: dict[str, int] = {}
    for finding in findings:
        step = _PENALTIES[finding.severity]
        cap = _MAX_PENALTY_PER_RULE[finding.severity]
        prev = by_rule.get(finding.rule_id, 0)
        by_rule[finding.rule_id] = min(cap, prev + step)

    score = max(0, 100 - sum(by_rule.values()))
    if not pqc_kex_present and score > 75:
        score = 75

    return score, score_to_grade(score)


def score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def finalize_target_result(result: TargetResult, pqc_kex_present: bool) -> TargetResult:
    result.pqc_ready = pqc_kex_present and not any(
        f.severity in (Severity.CRITICAL, Severity.HIGH) for f in result.findings
    )
    score, grade = compute_score(result.findings, pqc_kex_present=pqc_kex_present)
    result.score = score
    result.grade = grade
    result.findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.location))
    return result


def evaluate_certificate(
    cert: ParsedCertificate,
    location: str,
) -> tuple[CryptoAsset, list[Finding]]:
    key_meta = classify_public_key(
        cert.public_key_algorithm,
        bits=cert.key_bits,
        oid=cert.public_key_oid,
    )
    sig_meta = classify_signature_oid(cert.signature_oid)
    findings: list[Finding] = []

    asset = CryptoAsset(
        name=key_meta.name,
        kind=AssetKind.CERTIFICATE,
        location=location,
        status=key_meta.status,
        family=key_meta.family,
        primitive="signature",
        key_bits=cert.key_bits,
        nist_level=key_meta.nist_level,
        oid=cert.public_key_oid,
        standard=key_meta.standard,
        details={
            "subject": cert.subject,
            "issuer": cert.issuer,
            "signature_algorithm": cert.signature_algorithm,
            "signature_oid": cert.signature_oid,
            "curve": cert.curve,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "expired": cert.is_expired,
        },
    )

    if cert.is_expired:
        findings.append(
            Finding(
                rule_id="CERT-EXPIRED",
                title="Expired X.509 certificate",
                severity=Severity.HIGH,
                status=QuantumStatus.BROKEN,
                location=location,
                algorithm=key_meta.name,
                description=f"Certificate ({cert.subject}) expired on {cert.not_after}.",
                remediation=Remediation(
                    summary="Rotate and renew the expired certificate.",
                ),
            )
        )

    if sig_meta.status == QuantumStatus.BROKEN:
        findings.append(
            Finding(
                rule_id="CERT-WEAK-SIG",
                title="Certificate signed with broken hash algorithm",
                severity=Severity.CRITICAL,
                status=QuantumStatus.BROKEN,
                location=location,
                algorithm=sig_meta.name,
                description=f"Certificate ({cert.subject}) uses {sig_meta.name}.",
                remediation=Remediation(
                    summary="Re-issue the certificate with SHA-256/SHA-384 or ML-DSA.",
                ),
            )
        )

    if key_meta.status == QuantumStatus.BROKEN:
        findings.append(
            Finding(
                rule_id="CERT-WEAK-KEY",
                title="Classically weak certificate public key",
                severity=Severity.CRITICAL,
                status=QuantumStatus.BROKEN,
                location=location,
                algorithm=key_meta.name,
                description=f"Certificate ({cert.subject}) uses weak key {key_meta.name}.",
                remediation=Remediation(
                    summary="Replace with ECDSA P-256/P-384, RSA-3072+, or ML-DSA once CA-supported.",
                ),
            )
        )
    elif key_meta.status == QuantumStatus.VULNERABLE_AUTH:
        findings.append(
            Finding(
                rule_id="CERT-CLASSICAL-AUTH",
                title="Quantum-vulnerable certificate public key",
                severity=Severity.MEDIUM,
                status=QuantumStatus.VULNERABLE_AUTH,
                location=location,
                algorithm=key_meta.name,
                hndl_risk=False,
                sunset_year=key_meta.sunset_year,
                description=(
                    f"Certificate ({cert.subject}) uses {key_meta.name}. "
                    "Authentication is not exposed to Harvest-Now-Decrypt-Later, "
                    f"but NIST IR 8547 targets deprecation by {key_meta.sunset_year or 2030}."
                ),
                remediation=Remediation(
                    summary="Track this certificate in CBOM for automated ACME/PKI migration to ML-DSA (FIPS 204).",
                    reference="NIST IR 8547 / FIPS 204",
                ),
            )
        )

    return asset, findings
