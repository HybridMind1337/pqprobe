from __future__ import annotations

import re
from pathlib import Path

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity
from pqprobe.utils.fs import display_path, iter_files_safe, read_text_bounded, resolve_under_root
from pqprobe.utils.registry import classify_tls_group_name

_LEGACY_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.[01])?)(?!\.\d)\b", re.IGNORECASE)
_OPENSSL_MINPROTO_RE = re.compile(r"^\s*MinProtocol\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_OPENSSL_GROUPS_RE = re.compile(r"^\s*(?:Groups|Curves)\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)

_IPSEC_WEAK_RE = re.compile(r"\b(modp768|modp1024|modp1536|sha1|md5|3des|des)\b", re.IGNORECASE)
_IPSEC_PROPOSAL_RE = re.compile(r"^\s*(?:proposals|esp_proposals|ike|esp)\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_IPSEC_PQC_RE = re.compile(r"\b(ppk_id|ppk_required|ppk\s*=\s*insist|mlkem\d*|ke\d+_mlkem\d*)\b", re.IGNORECASE)

_POSTFIX_PROTO_RE = re.compile(
    r"^\s*(?:smtpd_tls_protocols|smtpd_tls_mandatory_protocols|smtp_tls_protocols)\s*=\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_POSTFIX_CURVES_RE = re.compile(r"^\s*tls_eecdh_auto_curves\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)

_DOVECOT_MINPROTO_RE = re.compile(r"^\s*ssl_min_protocol\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_DOVECOT_CURVES_RE = re.compile(r"^\s*ssl_curve_list\s*=\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _audit_openssl_and_crypto_policies(root: Path) -> tuple[list[CryptoAsset], list[Finding], dict[str, object], bool]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    meta: dict[str, object] = {}
    pqc_configured = False

    policy_cfg = resolve_under_root(root, "/etc/crypto-policies/config")
    if policy_cfg.is_file():
        text = read_text_bounded(policy_cfg, max_bytes=4096)
        if text:
            loc = display_path(policy_cfg, root)
            policy_val = ""
            for raw in text.splitlines():
                line = raw.split("#", 1)[0].strip()
                if line:
                    policy_val = line
                    break
            if policy_val:
                meta["crypto_policy"] = policy_val
                if policy_val.upper().startswith("LEGACY"):
                    findings.append(
                        Finding(
                            rule_id="HOST-CRYPTO-POLICY-LEGACY",
                            title="System crypto policy is set to LEGACY",
                            severity=Severity.HIGH,
                            status=QuantumStatus.BROKEN,
                            location=loc,
                            algorithm=policy_val,
                            hndl_risk=True,
                            description=f"{loc} sets the host crypto policy to {policy_val}, permitting SHA-1 and legacy TLS.",
                            remediation=Remediation(
                                summary="Switch system crypto policy to DEFAULT or FUTURE.",
                                snippet="update-crypto-policies --set FUTURE",
                            ),
                        )
                    )

    for rel in ("/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf"):
        cfg = resolve_under_root(root, rel)
        if not cfg.is_file():
            continue
        text = read_text_bounded(cfg, max_bytes=256 * 1024)
        if not text:
            continue
        loc = display_path(cfg, root)
        cleaned = "\n".join(line.split("#", 1)[0] for line in text.splitlines())

        for match in _OPENSSL_MINPROTO_RE.finditer(cleaned):
            val = match.group(1).strip()
            if _LEGACY_PROTO_RE.search(val):
                findings.append(
                    Finding(
                        rule_id="HOST-OPENSSL-LEGACY-TLS",
                        title="System openssl.cnf allows deprecated TLS/SSL MinProtocol",
                        severity=Severity.HIGH,
                        status=QuantumStatus.BROKEN,
                        location=loc,
                        algorithm=val,
                        hndl_risk=True,
                        description=f"MinProtocol = {val} in {loc} permits deprecated TLS/SSL versions.",
                        remediation=Remediation(
                            summary="Set MinProtocol = TLSv1.2 (or TLSv1.3) in openssl.cnf.",
                            snippet="MinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519:prime256v1",
                        ),
                    )
                )

        for match in _OPENSSL_GROUPS_RE.finditer(cleaned):
            raw_groups = match.group(1).strip()
            groups = [g.strip() for g in re.split(r"[:,\s]+", raw_groups) if g.strip()]
            has_pqc = False
            for grp in groups:
                gmeta = classify_tls_group_name(grp)
                assets.append(
                    CryptoAsset(
                        name=gmeta.name,
                        kind=AssetKind.KEY_EXCHANGE,
                        location=loc,
                        status=gmeta.status,
                        family=gmeta.family,
                        primitive=gmeta.primitive,
                        nist_level=gmeta.nist_level,
                        oid=gmeta.oid,
                        standard=gmeta.standard,
                    )
                )
                if gmeta.status == QuantumStatus.SAFE:
                    has_pqc = True
                    pqc_configured = True
            if groups and not has_pqc:
                findings.append(
                    Finding(
                        rule_id="HOST-OPENSSL-NO-PQC-GROUP",
                        title="System openssl.cnf Groups omits post-quantum hybrid ML-KEM",
                        severity=Severity.MEDIUM,
                        status=QuantumStatus.VULNERABLE_HNDL,
                        location=loc,
                        algorithm=":".join(groups[:4]),
                        hndl_risk=True,
                        sunset_year=2030,
                        description=f"System OpenSSL Groups in {loc} pins classical-only groups ({':'.join(groups)}).",
                        remediation=Remediation(
                            summary="Prepend X25519MLKEM768 in openssl.cnf Groups (requires OpenSSL 3.5+).",
                            snippet="Groups = X25519MLKEM768:X25519:prime256v1",
                        ),
                    )
                )

    return assets, findings, meta, pqc_configured


def _audit_ipsec(root: Path) -> tuple[list[CryptoAsset], list[Finding], int, bool]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    pqc_configured = False
    configs = 0

    candidates: list[Path] = []
    for rel in ("/etc/swanctl/swanctl.conf", "/etc/ipsec.conf"):
        p = resolve_under_root(root, rel)
        if p.is_file():
            candidates.append(p)
    for rel_dir in ("/etc/swanctl/conf.d", "/etc/ipsec.d"):
        candidates.extend(iter_files_safe(resolve_under_root(root, rel_dir), suffixes=(".conf",), max_files=50))

    for cfg in candidates:
        text = read_text_bounded(cfg, max_bytes=128 * 1024)
        if not text:
            continue
        cleaned = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        proposals = [m.group(1).strip() for m in _IPSEC_PROPOSAL_RE.finditer(cleaned)]
        has_pqc = bool(_IPSEC_PQC_RE.search(cleaned))
        if not proposals and not has_pqc:
            continue

        configs += 1
        loc = display_path(cfg, root)
        if has_pqc:
            pqc_configured = True

        assets.append(
            CryptoAsset(
                name="IPsec-IKEv2-PQC" if has_pqc else "IPsec-IKEv2",
                kind=AssetKind.VPN_TUNNEL,
                location=loc,
                status=QuantumStatus.SAFE if has_pqc else QuantumStatus.VULNERABLE_HNDL,
                family="IPsec",
                primitive="protocol",
                nist_level=3 if has_pqc else 0,
                standard="RFC 8784 / RFC 9370" if has_pqc else "RFC 7296",
            )
        )

        weak_tokens: list[str] = []
        for prop in proposals:
            weak_tokens.extend(m.group(1).lower() for m in _IPSEC_WEAK_RE.finditer(prop))
        if weak_tokens:
            uniq = sorted(set(weak_tokens))
            findings.append(
                Finding(
                    rule_id="VPN-IPSEC-WEAK-PROPOSAL",
                    title="IPsec configuration permits weak DH groups or legacy crypto",
                    severity=Severity.CRITICAL,
                    status=QuantumStatus.BROKEN,
                    location=loc,
                    algorithm=", ".join(uniq[:4]),
                    hndl_risk=True,
                    description=f"IPsec proposals in {loc} allow weak algorithms: {', '.join(uniq)}.",
                    remediation=Remediation(
                        summary="Use AES-256-GCM with SHA-384/512 and ECP-384/Curve25519 + ML-KEM or RFC 8784 PPK.",
                        snippet="proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768",
                    ),
                )
            )

        if not has_pqc:
            findings.append(
                Finding(
                    rule_id="VPN-IPSEC-NO-PQC",
                    title="IPsec tunnel lacks post-quantum PPK (RFC 8784) or ML-KEM (RFC 9370)",
                    severity=Severity.HIGH,
                    status=QuantumStatus.VULNERABLE_HNDL,
                    location=loc,
                    algorithm="IPsec-IKEv2",
                    hndl_risk=True,
                    sunset_year=2030,
                    description=f"IPsec config {loc} uses classical IKEv2 key exchange without RFC 8784 PPK or RFC 9370 ML-KEM.",
                    remediation=Remediation(
                        summary="Configure IKEv2 Post-Quantum Preshared Keys (ppk_id / ppk_required) or ke1_mlkem768.",
                        snippet="proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\nppk_required = yes",
                        reference="RFC 8784 / RFC 9370",
                    ),
                )
            )

    return assets, findings, configs, pqc_configured


def _audit_mail_tls(root: Path) -> tuple[list[CryptoAsset], list[Finding], int, bool]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    pqc_configured = False
    scanned = 0

    postfix_cfg = resolve_under_root(root, "/etc/postfix/main.cf")
    if postfix_cfg.is_file():
        text = read_text_bounded(postfix_cfg, max_bytes=256 * 1024)
        if text:
            scanned += 1
            loc = display_path(postfix_cfg, root)
            cleaned = "\n".join(line.split("#", 1)[0] for line in text.splitlines())

            for match in _POSTFIX_PROTO_RE.finditer(cleaned):
                val = match.group(1).strip()
                tokens = [t.strip() for t in re.split(r"[,\s]+", val) if t.strip()]
                enabled_legacy = [
                    t for t in tokens if not t.startswith("!") and _LEGACY_PROTO_RE.fullmatch(t)
                ]
                if enabled_legacy:
                    findings.append(
                        Finding(
                            rule_id="HOST-POSTFIX-LEGACY-TLS",
                            title="Postfix enables deprecated TLS/SSL protocols",
                            severity=Severity.HIGH,
                            status=QuantumStatus.BROKEN,
                            location=loc,
                            algorithm=", ".join(sorted(set(enabled_legacy))),
                            hndl_risk=True,
                            description=f"Postfix protocol policy in {loc} enables {', '.join(enabled_legacy)}.",
                            remediation=Remediation(
                                summary="Disable SSLv2, SSLv3, TLSv1, and TLSv1.1 in /etc/postfix/main.cf.",
                                snippet="smtpd_tls_protocols = >=TLSv1.2\nsmtpd_tls_mandatory_protocols = >=TLSv1.2",
                            ),
                        )
                    )

            for match in _POSTFIX_CURVES_RE.finditer(cleaned):
                curves = [c.strip() for c in re.split(r"[:,\s]+", match.group(1).strip()) if c.strip()]
                has_pqc = False
                for curve in curves:
                    cmeta = classify_tls_group_name(curve)
                    assets.append(
                        CryptoAsset(
                            name=cmeta.name,
                            kind=AssetKind.KEY_EXCHANGE,
                            location=loc,
                            status=cmeta.status,
                            family=cmeta.family,
                            primitive=cmeta.primitive,
                            nist_level=cmeta.nist_level,
                            oid=cmeta.oid,
                            standard=cmeta.standard,
                        )
                    )
                    if cmeta.status == QuantumStatus.SAFE:
                        has_pqc = True
                        pqc_configured = True
                if curves and not has_pqc:
                    findings.append(
                        Finding(
                            rule_id="HOST-POSTFIX-NO-PQC-CURVE",
                            title="Postfix tls_eecdh_auto_curves lacks post-quantum hybrid group",
                            severity=Severity.MEDIUM,
                            status=QuantumStatus.VULNERABLE_HNDL,
                            location=loc,
                            algorithm=":".join(curves[:4]),
                            hndl_risk=True,
                            sunset_year=2030,
                            description=f"Postfix tls_eecdh_auto_curves in {loc} only allows classical curves.",
                            remediation=Remediation(
                                summary="Prepend X25519MLKEM768 to tls_eecdh_auto_curves (OpenSSL 3.5+).",
                                snippet="tls_eecdh_auto_curves = X25519MLKEM768 X25519 secp256r1",
                            ),
                        )
                    )

    dovecot_candidates: list[Path] = []
    main_dc = resolve_under_root(root, "/etc/dovecot/dovecot.conf")
    if main_dc.is_file():
        dovecot_candidates.append(main_dc)
    dovecot_candidates.extend(
        iter_files_safe(resolve_under_root(root, "/etc/dovecot/conf.d"), suffixes=(".conf",), max_files=80)
    )

    for cfg in dovecot_candidates:
        text = read_text_bounded(cfg, max_bytes=128 * 1024)
        if not text:
            continue
        cleaned = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        min_matches = list(_DOVECOT_MINPROTO_RE.finditer(cleaned))
        curve_matches = list(_DOVECOT_CURVES_RE.finditer(cleaned))
        if not min_matches and not curve_matches:
            continue

        scanned += 1
        loc = display_path(cfg, root)

        for match in min_matches:
            val = match.group(1).strip()
            if _LEGACY_PROTO_RE.search(val):
                findings.append(
                    Finding(
                        rule_id="HOST-DOVECOT-LEGACY-TLS",
                        title="Dovecot ssl_min_protocol permits deprecated TLS/SSL",
                        severity=Severity.HIGH,
                        status=QuantumStatus.BROKEN,
                        location=loc,
                        algorithm=val,
                        hndl_risk=True,
                        description=f"ssl_min_protocol = {val} in {loc} allows legacy TLS/SSL versions.",
                        remediation=Remediation(
                            summary="Set ssl_min_protocol = TLSv1.2 (or TLSv1.3) in Dovecot.",
                            snippet="ssl_min_protocol = TLSv1.2\nssl_curve_list = X25519MLKEM768:X25519:prime256v1",
                        ),
                    )
                )

        for match in curve_matches:
            curves = [c.strip() for c in match.group(1).strip().split(":") if c.strip()]
            has_pqc = False
            for curve in curves:
                cmeta = classify_tls_group_name(curve)
                assets.append(
                    CryptoAsset(
                        name=cmeta.name,
                        kind=AssetKind.KEY_EXCHANGE,
                        location=loc,
                        status=cmeta.status,
                        family=cmeta.family,
                        primitive=cmeta.primitive,
                        nist_level=cmeta.nist_level,
                        oid=cmeta.oid,
                        standard=cmeta.standard,
                    )
                )
                if cmeta.status == QuantumStatus.SAFE:
                    has_pqc = True
                    pqc_configured = True
            if curves and not has_pqc:
                findings.append(
                    Finding(
                        rule_id="HOST-DOVECOT-NO-PQC-CURVE",
                        title="Dovecot ssl_curve_list lacks post-quantum hybrid group",
                        severity=Severity.MEDIUM,
                        status=QuantumStatus.VULNERABLE_HNDL,
                        location=loc,
                        algorithm=":".join(curves[:4]),
                        hndl_risk=True,
                        sunset_year=2030,
                        description=f"Dovecot ssl_curve_list in {loc} only enables classical curves.",
                        remediation=Remediation(
                            summary="Add X25519MLKEM768 to ssl_curve_list in Dovecot.",
                            snippet="ssl_curve_list = X25519MLKEM768:X25519:prime256v1",
                        ),
                    )
                )

    return assets, findings, scanned, pqc_configured


def audit_host_system(root: Path) -> tuple[list[CryptoAsset], list[Finding], dict[str, object], bool]:
    ossl_assets, ossl_findings, ossl_meta, ossl_pqc = _audit_openssl_and_crypto_policies(root)
    ipsec_assets, ipsec_findings, ipsec_count, ipsec_pqc = _audit_ipsec(root)
    mail_assets, mail_findings, mail_count, mail_pqc = _audit_mail_tls(root)

    meta: dict[str, object] = {
        **ossl_meta,
        "ipsec_configs_scanned": ipsec_count,
        "mail_tls_configs_scanned": mail_count,
    }
    return (
        ossl_assets + ipsec_assets + mail_assets,
        ossl_findings + ipsec_findings + mail_findings,
        meta,
        ossl_pqc or ipsec_pqc or mail_pqc,
    )
