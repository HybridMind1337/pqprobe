from __future__ import annotations

from pathlib import Path

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity
from pqprobe.utils.fs import (
    display_path,
    is_group_or_world_readable,
    iter_files_safe,
    read_text_bounded,
    resolve_under_root,
)
from pqprobe.utils.registry import classify_cipher, classify_public_key, classify_ssh_kex, classify_ssh_mac
from pqprobe.utils.ssh_keys import parse_openssh_pubkey


def _parse_sshd_directives(root: Path) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Parse sshd_config and sshd_config.d/*.conf using OpenSSH first-match semantics."""
    directives: dict[str, tuple[str, str]] = {}
    scanned_files: list[str] = []

    config_files: list[Path] = []
    main_cfg = resolve_under_root(root, "/etc/ssh/sshd_config")
    if main_cfg.is_file():
        config_files.append(main_cfg)

    dropin_dir = resolve_under_root(root, "/etc/ssh/sshd_config.d")
    if dropin_dir.is_dir():
        config_files.extend(iter_files_safe(dropin_dir, suffixes=(".conf",), max_files=100))

    for cfg in config_files:
        text = read_text_bounded(cfg)
        if text is None:
            continue
        loc_path = display_path(cfg, root)
        scanned_files.append(loc_path)
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            key = parts[0].lower()
            if key == "match":
                break  # Stop before conditional Match blocks for global policy
            if key not in directives:
                directives[key] = (parts[1].strip(), loc_path)

    return directives, scanned_files


def audit_host_ssh(root: Path) -> tuple[list[CryptoAsset], list[Finding], dict[str, object], bool]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    directives, scanned_files = _parse_sshd_directives(root)
    pqc_kex_configured = False

    if "kexalgorithms" in directives:
        val, loc = directives["kexalgorithms"]
        algs = [a.strip().lstrip("+-^") for a in val.split(",") if a.strip()]
        pqc_algs: list[str] = []
        broken_algs: list[str] = []

        for alg in algs:
            meta = classify_ssh_kex(alg)
            assets.append(
                CryptoAsset(
                    name=meta.name,
                    kind=AssetKind.KEY_EXCHANGE,
                    location=loc,
                    status=meta.status,
                    family=meta.family,
                    primitive=meta.primitive,
                    nist_level=meta.nist_level,
                    oid=meta.oid,
                    standard=meta.standard,
                )
            )
            if meta.status == QuantumStatus.SAFE:
                pqc_algs.append(alg)
            elif meta.status == QuantumStatus.BROKEN:
                broken_algs.append(alg)

        if pqc_algs:
            pqc_kex_configured = True
        else:
            findings.append(
                Finding(
                    rule_id="HOST-SSH-NO-PQC-KEX",
                    title="sshd_config KexAlgorithms lacks post-quantum hybrid KEX",
                    severity=Severity.HIGH,
                    status=QuantumStatus.VULNERABLE_HNDL,
                    location=loc,
                    algorithm=", ".join(algs[:3]),
                    hndl_risk=True,
                    sunset_year=2030,
                    description=(
                        f"{loc} explicitly restricts KexAlgorithms without ML-KEM or sntrup761 hybrid KEX."
                    ),
                    remediation=Remediation(
                        summary="Add mlkem768x25519-sha256 and sntrup761x25519-sha512@openssh.com to KexAlgorithms.",
                        snippet="KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                    ),
                )
            )

        if broken_algs:
            findings.append(
                Finding(
                    rule_id="HOST-SSH-WEAK-KEX",
                    title="sshd_config enables broken SHA-1/group1 KEX",
                    severity=Severity.CRITICAL,
                    status=QuantumStatus.BROKEN,
                    location=loc,
                    algorithm=", ".join(broken_algs[:3]),
                    hndl_risk=True,
                    description=f"Insecure KEX configured in {loc}: {', '.join(broken_algs)}.",
                    remediation=Remediation(
                        summary="Remove SHA-1 and group1 KEX entries from sshd_config.",
                    ),
                )
            )
    elif scanned_files:
        findings.append(
            Finding(
                rule_id="HOST-SSH-IMPLICIT-KEX",
                title="sshd_config does not explicitly pin post-quantum KexAlgorithms",
                severity=Severity.LOW,
                status=QuantumStatus.TRANSITIONAL,
                location=scanned_files[0],
                algorithm="openssh-default",
                description=(
                    "KexAlgorithms is not explicitly set; PQC readiness depends on the installed OpenSSH version "
                    "(requires OpenSSH 9.0+ for sntrup761 or 9.9+/10.0 for mlkem768x25519)."
                ),
                remediation=Remediation(
                    summary="Pin KexAlgorithms in /etc/ssh/sshd_config.d/99-pqc.conf.",
                    snippet="KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                ),
            )
        )

    if "ciphers" in directives:
        val, loc = directives["ciphers"]
        ciphers = [c.strip().lstrip("+-^") for c in val.split(",") if c.strip()]
        broken_ciphers = [c for c in ciphers if classify_cipher(c).status == QuantumStatus.BROKEN]
        if broken_ciphers:
            findings.append(
                Finding(
                    rule_id="HOST-SSH-WEAK-CIPHER",
                    title="Weak symmetric ciphers enabled in sshd_config",
                    severity=Severity.HIGH,
                    status=QuantumStatus.BROKEN,
                    location=loc,
                    algorithm=", ".join(broken_ciphers[:3]),
                    description=f"Legacy ciphers enabled in {loc}: {', '.join(broken_ciphers)}.",
                    remediation=Remediation(
                        summary="Restrict Ciphers to 256-bit AEAD suites.",
                        snippet="Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                    ),
                )
            )

    if "macs" in directives:
        val, loc = directives["macs"]
        macs = [m.strip().lstrip("+-^") for m in val.split(",") if m.strip()]
        broken_macs: list[str] = []
        for mac in macs:
            mmeta = classify_ssh_mac(mac)
            assets.append(
                CryptoAsset(
                    name=mac,
                    kind=AssetKind.MAC,
                    location=loc,
                    status=mmeta.status,
                    family=mmeta.family,
                    primitive=mmeta.primitive,
                    nist_level=mmeta.nist_level,
                )
            )
            if mmeta.status == QuantumStatus.BROKEN:
                broken_macs.append(mac)
        if broken_macs:
            findings.append(
                Finding(
                    rule_id="HOST-SSH-WEAK-MAC",
                    title="Weak SSH MAC algorithms enabled in sshd_config",
                    severity=Severity.MEDIUM,
                    status=QuantumStatus.BROKEN,
                    location=loc,
                    algorithm=", ".join(broken_macs[:3]),
                    description=f"Legacy MACs enabled in {loc}: {', '.join(broken_macs)}.",
                    remediation=Remediation(
                        summary="Restrict MACs to SHA-256/SHA-512 Encrypt-then-MAC algorithms.",
                        snippet="MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
                    ),
                )
            )

    # Inspect SSH host public keys (never read private key material)
    ssh_dir = resolve_under_root(root, "/etc/ssh")
    host_keys_found = 0
    for pub_file in iter_files_safe(ssh_dir, suffixes=(".pub",), max_files=50):
        if not pub_file.name.startswith("ssh_host_"):
            continue
        text = read_text_bounded(pub_file, max_bytes=16384)
        if not text:
            continue
        parsed = parse_openssh_pubkey(text)
        if not parsed:
            continue
        host_keys_found += 1
        loc = display_path(pub_file, root)
        meta = classify_public_key(parsed.algorithm, bits=parsed.bits)
        assets.append(
            CryptoAsset(
                name=meta.name,
                kind=AssetKind.PUBLIC_KEY,
                location=loc,
                status=meta.status,
                family=meta.family,
                primitive="signature",
                key_bits=parsed.bits,
            )
        )
        if meta.status == QuantumStatus.BROKEN:
            findings.append(
                Finding(
                    rule_id="HOST-SSH-WEAK-KEY",
                    title="Weak SSH host key present",
                    severity=Severity.CRITICAL,
                    status=QuantumStatus.BROKEN,
                    location=loc,
                    algorithm=meta.name,
                    description=f"Host key {loc} uses weak algorithm {meta.name}.",
                    remediation=Remediation(
                        summary="Remove the weak host key and regenerate with Ed25519.",
                        snippet="rm -f /etc/ssh/ssh_host_dsa_key* && ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''",
                    ),
                )
            )

        priv_candidate = pub_file.with_suffix("")
        if priv_candidate.is_file() and is_group_or_world_readable(priv_candidate):
            findings.append(
                Finding(
                    rule_id="HOST-SSH-KEY-PERMS",
                    title="Overly permissive SSH private host key",
                    severity=Severity.HIGH,
                    status=QuantumStatus.BROKEN,
                    location=display_path(priv_candidate, root),
                    algorithm=meta.name,
                    description="Private host key is readable by group or other users.",
                    remediation=Remediation(
                        summary="Restrict private key permissions to 0600.",
                        snippet=f"chmod 600 {display_path(priv_candidate, root)}",
                    ),
                )
            )

    meta_summary = {
        "ssh_configs_scanned": len(scanned_files),
        "ssh_host_keys_found": host_keys_found,
        "ssh_pqc_kex_configured": pqc_kex_configured,
    }
    return assets, findings, meta_summary, pqc_kex_configured
