from __future__ import annotations

import re
from pathlib import Path

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity
from pqprobe.services.host_certs import audit_local_certs, probe_local_openssl
from pqprobe.utils.fs import display_path, iter_files_safe, read_text_bounded, resolve_under_root
from pqprobe.utils.registry import classify_tls_group_name

_NGINX_PROTO_RE = re.compile(r"\bssl_protocols\s+([^;]+);", re.IGNORECASE)
_NGINX_CURVE_RE = re.compile(r"\bssl_ecdh_curve\s+([^;]+);", re.IGNORECASE)
_APACHE_PROTO_RE = re.compile(r"^\s*SSLProtocol\s+(.+)$", re.IGNORECASE | re.MULTILINE)
_HAPROXY_CURVE_RE = re.compile(r"^\s*ssl-default-bind-curves\s+(.+)$", re.IGNORECASE | re.MULTILINE)
_LEGACY_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.[01])?)(?!\.\d)\b", re.IGNORECASE)


def _audit_nginx(root: Path) -> tuple[list[CryptoAsset], list[Finding], bool, int]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    pqc_configured = False
    scanned = 0

    candidates: list[Path] = []
    main_conf = resolve_under_root(root, "/etc/nginx/nginx.conf")
    if main_conf.is_file():
        candidates.append(main_conf)
    for rel_dir in ("/etc/nginx/conf.d", "/etc/nginx/sites-enabled"):
        candidates.extend(iter_files_safe(resolve_under_root(root, rel_dir), max_files=100))

    for cfg in candidates:
        text = read_text_bounded(cfg)
        if text is None:
            continue
        scanned += 1
        loc = display_path(cfg, root)
        cleaned = "\n".join(line.split("#", 1)[0] for line in text.splitlines())

        for match in _NGINX_PROTO_RE.finditer(cleaned):
            val = match.group(1).strip()
            legacy = _LEGACY_PROTO_RE.findall(val)
            if legacy:
                findings.append(
                    Finding(
                        rule_id="HOST-NGINX-LEGACY-TLS",
                        title="Nginx enables deprecated TLS/SSL protocols",
                        severity=Severity.CRITICAL,
                        status=QuantumStatus.BROKEN,
                        location=loc,
                        algorithm=", ".join(sorted(set(legacy))),
                        hndl_risk=True,
                        description=f"ssl_protocols in {loc} allows deprecated protocols: {val}.",
                        remediation=Remediation(
                            summary="Restrict ssl_protocols to TLSv1.2 and TLSv1.3.",
                            snippet="ssl_protocols TLSv1.2 TLSv1.3;",
                        ),
                    )
                )
            elif "tlsv1.3" not in val.lower():
                findings.append(
                    Finding(
                        rule_id="HOST-NGINX-NO-TLS13",
                        title="Nginx ssl_protocols omits TLSv1.3",
                        severity=Severity.HIGH,
                        status=QuantumStatus.VULNERABLE_HNDL,
                        location=loc,
                        algorithm=val,
                        hndl_risk=True,
                        description=f"TLS 1.3 is disabled in {loc}, blocking ML-KEM hybrid key exchange.",
                        remediation=Remediation(
                            summary="Enable TLSv1.3 and X25519MLKEM768.",
                            snippet="ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                        ),
                    )
                )

        curve_matches = list(_NGINX_CURVE_RE.finditer(cleaned))
        if curve_matches:
            for match in curve_matches:
                curves = [c.strip() for c in match.group(1).split(":") if c.strip()]
                has_pqc = False
                for curve in curves:
                    meta = classify_tls_group_name(curve)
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
                        has_pqc = True
                        pqc_configured = True
                if not has_pqc:
                    findings.append(
                        Finding(
                            rule_id="HOST-NGINX-NO-PQC-CURVE",
                            title="Nginx ssl_ecdh_curve lacks post-quantum hybrid group",
                            severity=Severity.HIGH,
                            status=QuantumStatus.VULNERABLE_HNDL,
                            location=loc,
                            algorithm=":".join(curves),
                            hndl_risk=True,
                            sunset_year=2030,
                            description=f"ssl_ecdh_curve in {loc} only enables classical curves ({':'.join(curves)}).",
                            remediation=Remediation(
                                summary="Prepend X25519MLKEM768 in ssl_ecdh_curve (requires OpenSSL 3.5+).",
                                snippet="ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                            ),
                        )
                    )
        elif "ssl_certificate" in cleaned.lower():
            findings.append(
                Finding(
                    rule_id="HOST-NGINX-NO-PQC-CURVE",
                    title="Nginx TLS server block does not configure PQC key exchange curve",
                    severity=Severity.MEDIUM,
                    status=QuantumStatus.VULNERABLE_HNDL,
                    location=loc,
                    algorithm="nginx-default",
                    hndl_risk=True,
                    description=f"TLS is configured in {loc} without an explicit post-quantum ssl_ecdh_curve.",
                    remediation=Remediation(
                        summary="Explicitly configure X25519MLKEM768 in Nginx.",
                        snippet="ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                    ),
                )
            )

    return assets, findings, pqc_configured, scanned


def _audit_apache_and_haproxy(root: Path) -> tuple[list[CryptoAsset], list[Finding], bool]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    pqc_configured = False

    for rel_dir in ("/etc/apache2/mods-enabled", "/etc/apache2/sites-enabled", "/etc/httpd/conf.d"):
        for cfg in iter_files_safe(resolve_under_root(root, rel_dir), suffixes=(".conf",), max_files=80):
            text = read_text_bounded(cfg)
            if not text:
                continue
            loc = display_path(cfg, root)
            for match in _APACHE_PROTO_RE.finditer(text):
                tokens = match.group(1).strip().split()
                enabled_legacy = [
                    t for t in tokens if not t.startswith("-") and _LEGACY_PROTO_RE.fullmatch(t.lstrip("+"))
                ]
                if enabled_legacy:
                    findings.append(
                        Finding(
                            rule_id="HOST-APACHE-LEGACY-TLS",
                            title="Apache SSLProtocol enables deprecated TLS/SSL version",
                            severity=Severity.CRITICAL,
                            status=QuantumStatus.BROKEN,
                            location=loc,
                            algorithm=", ".join(enabled_legacy),
                            hndl_risk=True,
                            description=f"SSLProtocol in {loc} enables {', '.join(enabled_legacy)}.",
                            remediation=Remediation(
                                summary="Disable legacy protocols and require TLSv1.2+ / TLSv1.3.",
                                snippet="SSLProtocol -all +TLSv1.2 +TLSv1.3",
                            ),
                        )
                    )

    haproxy_cfg = resolve_under_root(root, "/etc/haproxy/haproxy.cfg")
    if haproxy_cfg.is_file():
        text = read_text_bounded(haproxy_cfg)
        if text:
            loc = display_path(haproxy_cfg, root)
            for match in _HAPROXY_CURVE_RE.finditer(text):
                curves = [c.strip() for c in match.group(1).split(":") if c.strip()]
                has_pqc = False
                for curve in curves:
                    meta = classify_tls_group_name(curve)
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
                        has_pqc = True
                        pqc_configured = True
                if not has_pqc:
                    findings.append(
                        Finding(
                            rule_id="HOST-HAPROXY-NO-PQC-CURVE",
                            title="HAProxy ssl-default-bind-curves lacks PQC hybrid group",
                            severity=Severity.HIGH,
                            status=QuantumStatus.VULNERABLE_HNDL,
                            location=loc,
                            algorithm=":".join(curves),
                            hndl_risk=True,
                            description=f"HAProxy curves in {loc} do not include X25519MLKEM768.",
                            remediation=Remediation(
                                summary="Add X25519MLKEM768 to ssl-default-bind-curves.",
                                snippet="ssl-default-bind-curves X25519MLKEM768:X25519:P-256",
                            ),
                        )
                    )

    return assets, findings, pqc_configured


def audit_host_tls(
    root: Path,
    extra_cert_dirs: list[Path] | None = None,
) -> tuple[list[CryptoAsset], list[Finding], dict[str, object], bool]:
    ng_assets, ng_findings, ng_pqc, ng_scanned = _audit_nginx(root)
    ap_assets, ap_findings, ha_pqc = _audit_apache_and_haproxy(root)
    cert_assets, cert_findings, cert_count = audit_local_certs(root, extra_cert_dirs or [])
    ossl_info, ossl_findings = probe_local_openssl(root)

    meta: dict[str, object] = {
        "nginx_configs_scanned": ng_scanned,
        "certificates_scanned": cert_count,
        **ossl_info,
    }
    return ng_assets + ap_assets + cert_assets, ng_findings + ap_findings + cert_findings + ossl_findings, meta, (ng_pqc or ha_pqc)
