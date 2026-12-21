from __future__ import annotations

from pqprobe.models.enums import AssetKind, QuantumStatus, Severity
from pqprobe.models.report import ComplianceCheck, ScanReport


def evaluate_compliance(report: ScanReport) -> list[ComplianceCheck]:
    """Map scan findings and crypto assets to NIST IR 8547, CNSA 2.0, and NIS2/DORA."""
    valid_results = [r for r in report.results if r.error is None]
    all_findings = [f for r in valid_results for f in r.findings]
    all_assets = [a for r in valid_results for a in r.assets]

    hndl_findings = [f for f in all_findings if f.hndl_risk]
    broken_findings = [f for f in all_findings if f.status == QuantumStatus.BROKEN]
    sym128_findings = [
        f for f in all_findings if f.rule_id in ("TLS-SYM-128", "SSH-NO-256-CIPHER")
    ]
    pqc_kex_assets = [
        a
        for a in all_assets
        if a.kind == AssetKind.KEY_EXCHANGE and a.status == QuantumStatus.SAFE
    ]
    classical_auth = [
        f for f in all_findings if f.status == QuantumStatus.VULNERABLE_AUTH
    ]

    checks: list[ComplianceCheck] = []

    # 1. NIST IR 8547: Key Establishment & HNDL Protection
    if not valid_results:
        kex_status = "WARN"
        kex_msg = "No reachable targets evaluated."
    elif hndl_findings:
        kex_status = "FAIL"
        kex_msg = f"{len(hndl_findings)} HNDL key-exchange/protocol gap(s) detected; migrate to FIPS 203 ML-KEM."
    elif pqc_kex_assets:
        kex_status = "PASS"
        kex_msg = "Hybrid or pure post-quantum key exchange active across scanned targets."
    else:
        kex_status = "WARN"
        kex_msg = "No post-quantum key exchange verified."

    checks.append(
        ComplianceCheck(
            framework="NIST IR 8547",
            control="Key Establishment (FIPS 203)",
            status=kex_status,
            deadline="2030 deprecate / 2035 disallow",
            summary=kex_msg,
        )
    )

    # 2. NIST IR 8547: Digital Signatures & PKI Auth
    if broken_findings:
        auth_status = "FAIL"
        auth_msg = f"{len(broken_findings)} classically weak/broken cryptographic finding(s) require immediate remediation."
    elif classical_auth:
        auth_status = "WARN"
        auth_msg = f"{len(classical_auth)} classical RSA/ECDSA cert(s) tracked for FIPS 204 ML-DSA migration."
    else:
        auth_status = "PASS"
        auth_msg = "No vulnerable classical certificate signatures flagged."

    checks.append(
        ComplianceCheck(
            framework="NIST IR 8547",
            control="Signatures (FIPS 204/205)",
            status=auth_status,
            deadline="2030 deprecate / 2035 disallow",
            summary=auth_msg,
        )
    )

    # 3. NSA CNSA 2.0: Symmetric 256-bit & ML-KEM-1024 / 768
    if broken_findings or hndl_findings:
        cnsa_status = "FAIL"
        cnsa_msg = "Classical key exchange or weak algorithms block CNSA 2.0 alignment."
    elif sym128_findings:
        cnsa_status = "WARN"
        cnsa_msg = "128-bit symmetric suites detected; CNSA 2.0 requires AES-256 / SHA-384+."
    else:
        cnsa_status = "PASS"
        cnsa_msg = "256-bit AEAD suites and post-quantum KEX active."

    checks.append(
        ComplianceCheck(
            framework="NSA CNSA 2.0",
            control="AES-256 + ML-KEM Suite",
            status=cnsa_status,
            deadline="2025-2030 transition / 2033 full",
            summary=cnsa_msg,
        )
    )

    # 4. EU NIS2 / DORA: Cryptographic Hygiene & CBOM Inventory
    crit_or_high = [f for f in all_findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if crit_or_high:
        nis_status = "FAIL"
        nis_msg = f"{len(crit_or_high)} critical/high crypto finding(s); export CycloneDX CBOM and remediate HNDL gaps."
    else:
        nis_status = "PASS"
        nis_msg = f"Inventory captured ({len(all_assets)} crypto asset(s)) with no critical or high gaps."

    checks.append(
        ComplianceCheck(
            framework="EU NIS2 / DORA",
            control="Crypto-Agility & CBOM",
            status=nis_status,
            deadline="Active (ongoing audit)",
            summary=nis_msg,
        )
    )

    return checks
