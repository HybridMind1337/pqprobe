from __future__ import annotations

import ssl

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity, TargetType
from pqprobe.models.report import TargetResult
from pqprobe.services.scoring import evaluate_certificate, finalize_target_result
from pqprobe.utils.asn1 import ASN1Error, ParsedCertificate, parse_certificate_der
from pqprobe.utils.binary import DecodeError
from pqprobe.utils.network import TargetEndpoint, open_tcp, recv_exact
from pqprobe.utils.starttls import negotiate_starttls
from pqprobe.utils.registry import (
    PQC_TLS_GROUP_IDS,
    TLS_CIPHER_SUITES,
    classify_cipher,
    classify_tls_group,
)
from pqprobe.utils.tls_wire import (
    HRR_RANDOM,
    MAX_TLS_RECORD,
    TLS_VERSION_NAMES,
    VALID_X25519_SHARE,
    VALID_X25519MLKEM768_SHARE,
    ServerHelloInfo,
    build_client_hello,
    is_ip_literal,
    parse_handshake_record,
    parse_server_hello,
)

__all__ = ["HRR_RANDOM", "build_client_hello", "parse_server_hello", "probe_tls"]


def _send_and_read_server_hello(
    host: str,
    port: int,
    client_hello: bytes,
    timeout: float,
    starttls: str | None = None,
) -> ServerHelloInfo | None:
    with open_tcp(host, port, timeout) as sock:
        if starttls:
            negotiate_starttls(sock, starttls)
        sock.sendall(client_hello)
        header = recv_exact(sock, 5, max_length=5)
        content_type = header[0]
        record_len = int.from_bytes(header[3:5], "big")
        if record_len > MAX_TLS_RECORD:
            raise DecodeError(f"TLS record too large: {record_len}")
        payload = recv_exact(sock, record_len, max_length=MAX_TLS_RECORD)
    return parse_handshake_record(content_type, payload)


def _fetch_peer_certificate(
    host: str,
    port: int,
    timeout: float,
    starttls: str | None = None,
) -> ParsedCertificate | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    server_hostname = None if is_ip_literal(host) else host
    try:
        with open_tcp(host, port, timeout) as raw_sock:
            if starttls:
                negotiate_starttls(raw_sock, starttls)
            with ctx.wrap_socket(raw_sock, server_hostname=server_hostname) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError, EOFError, DecodeError, ValueError):
        return None
    if not der:
        return None
    try:
        return parse_certificate_der(der)
    except ASN1Error:
        return None


def _probe_all_pqc_groups(
    host: str,
    port: int,
    timeout: float,
    starttls: str | None = None,
) -> list[int]:
    """Probe each standardized and draft PQC group individually via TLS 1.3 HRR."""
    supported: list[int] = []
    per_probe_timeout = min(timeout, 3.0)
    for gid in PQC_TLS_GROUP_IDS:
        try:
            hello = build_client_hello(
                server_name=host,
                groups=(gid,),
                key_shares=(),
                tls_versions=(0x0304,),
            )
            sh = _send_and_read_server_hello(host, port, hello, per_probe_timeout, starttls=starttls)
            if sh is not None and sh.selected_group == gid:
                supported.append(gid)
        except (OSError, EOFError, DecodeError, ValueError):
            continue
    return supported


def probe_tls(
    endpoint: TargetEndpoint,
    timeout: float = 5.0,
    all_groups: bool = False,
    starttls: str | None = None,
) -> TargetResult:
    result = TargetResult(target=endpoint.label, target_type=TargetType.TLS)
    combined_groups = PQC_TLS_GROUP_IDS + (0x001D, 0x0017, 0x0018, 0x0019)

    sh: ServerHelloInfo | None = None
    primary_err: Exception | None = None
    pqc_intolerant = False

    try:
        primary_hello = build_client_hello(
            server_name=endpoint.host,
            groups=combined_groups,
            key_shares=(
                (0x11EC, VALID_X25519MLKEM768_SHARE),
                (0x001D, VALID_X25519_SHARE),
            ),
        )
        sh = _send_and_read_server_hello(
            endpoint.host,
            endpoint.port,
            primary_hello,
            timeout,
            starttls=starttls,
        )
    except (EOFError, ConnectionResetError, TimeoutError, DecodeError) as exc:
        # Some middleboxes/load balancers drop multi-segment PQC ClientHellos instead of sending a TLS alert.
        primary_err = exc
        pqc_intolerant = True
    except (OSError, ValueError) as exc:
        result.error = f"TLS probe failed: {exc}"
        result.score = 0
        result.grade = "F"
        return result

    if sh is None:
        try:
            fallback_hello = build_client_hello(
                server_name=endpoint.host,
                groups=(0x001D, 0x0017, 0x0018),
                key_shares=((0x001D, VALID_X25519_SHARE),),
            )
            sh = _send_and_read_server_hello(
                endpoint.host,
                endpoint.port,
                fallback_hello,
                timeout,
                starttls=starttls,
            )
        except (OSError, EOFError, DecodeError, ValueError) as exc:
            err_msg = primary_err or exc
            result.error = f"TLS probe failed: {err_msg}"
            result.score = 0
            result.grade = "F"
            return result

    if sh is None:
        result.error = "TLS server returned handshake alert"
        result.score = 0
        result.grade = "F"
        return result

    pqc_hrr_group: int | None = None
    if (
        not pqc_intolerant
        and sh.tls_version == 0x0304
        and (sh.selected_group is None or sh.selected_group not in PQC_TLS_GROUP_IDS)
    ):
        try:
            pqc_only = build_client_hello(
                server_name=endpoint.host,
                groups=PQC_TLS_GROUP_IDS,
                key_shares=(),
                tls_versions=(0x0304,),
            )
            hrr = _send_and_read_server_hello(
                endpoint.host,
                endpoint.port,
                pqc_only,
                timeout,
                starttls=starttls,
            )
            if hrr and hrr.selected_group in PQC_TLS_GROUP_IDS:
                pqc_hrr_group = hrr.selected_group
        except (OSError, EOFError, DecodeError, ValueError):
            pass

    supported_pqc: list[int] = []
    if all_groups and not pqc_intolerant and sh.tls_version == 0x0304:
        supported_pqc = _probe_all_pqc_groups(endpoint.host, endpoint.port, timeout, starttls=starttls)
        if pqc_hrr_group is None and supported_pqc and (
            sh.selected_group is None or sh.selected_group not in PQC_TLS_GROUP_IDS
        ):
            pqc_hrr_group = supported_pqc[0]

    cert = _fetch_peer_certificate(endpoint.host, endpoint.port, timeout, starttls=starttls)
    res = _build_tls_result(result, sh, pqc_hrr_group, cert, supported_pqc=supported_pqc)
    if pqc_intolerant:
        res.metadata["pqc_clienthello_intolerant"] = True
    if starttls:
        res.metadata["starttls"] = starttls
    return res


def _build_tls_result(
    result: TargetResult,
    sh: ServerHelloInfo,
    pqc_hrr_group: int | None,
    cert: ParsedCertificate | None,
    supported_pqc: list[int] | None = None,
) -> TargetResult:
    ver_name = TLS_VERSION_NAMES.get(sh.tls_version, f"0x{sh.tls_version:04x}")
    cipher_name = TLS_CIPHER_SUITES.get(sh.cipher_suite, f"0x{sh.cipher_suite:04x}")
    cipher_meta = classify_cipher(cipher_name)
    effective_group_id = pqc_hrr_group if pqc_hrr_group is not None else sh.selected_group
    group_meta = classify_tls_group(effective_group_id) if effective_group_id is not None else None

    result.metadata = {
        "tls_version": ver_name,
        "cipher_suite": cipher_name,
        "key_exchange": group_meta.name if group_meta else "TLS 1.2 (classical)",
        "hrr_pqc_probe": pqc_hrr_group is not None,
    }
    if supported_pqc:
        result.metadata["supported_pqc_groups"] = [classify_tls_group(g).name for g in supported_pqc]
        if 0x6399 in supported_pqc and 0x11EC in supported_pqc:
            result.findings.append(
                Finding(
                    rule_id="TLS-KYBER-DRAFT-ENABLED",
                    title="Deprecated Kyber draft still accepted alongside ML-KEM",
                    severity=Severity.LOW,
                    status=QuantumStatus.TRANSITIONAL,
                    location=result.target,
                    algorithm="X25519Kyber768Draft00",
                    description=(
                        "Server supports standardized X25519MLKEM768 (0x11ec) but still accepts "
                        "deprecated X25519Kyber768Draft00 (0x6399)."
                    ),
                    remediation=Remediation(
                        summary="Retire X25519Kyber768Draft00 once legacy draft clients have upgraded.",
                        reference="NIST FIPS 203",
                    ),
                )
            )

    proto_status = (
        QuantumStatus.SAFE
        if sh.tls_version >= 0x0304
        else (QuantumStatus.VULNERABLE_HNDL if sh.tls_version == 0x0303 else QuantumStatus.BROKEN)
    )
    result.assets.append(
        CryptoAsset(ver_name, AssetKind.PROTOCOL, result.target, proto_status, family="TLS", primitive="protocol")
    )

    if sh.tls_version < 0x0303:
        result.findings.append(
            Finding(
                rule_id="TLS-LEGACY-PROTO",
                title="Deprecated TLS protocol version",
                severity=Severity.CRITICAL,
                status=QuantumStatus.BROKEN,
                location=result.target,
                algorithm=ver_name,
                hndl_risk=True,
                description=f"Server negotiated {ver_name}, which is classically insecure and cannot use PQC key exchange.",
                remediation=Remediation(
                    summary="Disable TLS 1.0/1.1 and enable TLS 1.3 with X25519MLKEM768.",
                    snippet="ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                ),
            )
        )
    elif sh.tls_version == 0x0303:
        result.findings.append(
            Finding(
                rule_id="TLS-NO-13",
                title="TLS 1.3 not negotiated (PQC unavailable)",
                severity=Severity.HIGH,
                status=QuantumStatus.VULNERABLE_HNDL,
                location=result.target,
                algorithm=ver_name,
                hndl_risk=True,
                sunset_year=2030,
                description="Standardized post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.",
                remediation=Remediation(
                    summary="Enable TLS 1.3 with OpenSSL 3.5+ / BoringSSL / Go 1.24+.",
                    snippet="ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                ),
            )
        )

    pqc_kex_present = False
    if group_meta is not None:
        result.assets.append(
            CryptoAsset(
                name=group_meta.name,
                kind=AssetKind.KEY_EXCHANGE,
                location=result.target,
                status=group_meta.status,
                family=group_meta.family,
                primitive=group_meta.primitive,
                nist_level=group_meta.nist_level,
                oid=group_meta.oid,
                standard=group_meta.standard,
            )
        )
        if group_meta.status == QuantumStatus.SAFE:
            pqc_kex_present = True
        elif group_meta.status == QuantumStatus.TRANSITIONAL:
            pqc_kex_present = True
            result.findings.append(
                Finding(
                    rule_id="TLS-KYBER-DRAFT",
                    title="Transitional Kyber draft group in use",
                    severity=Severity.LOW,
                    status=QuantumStatus.TRANSITIONAL,
                    location=result.target,
                    algorithm=group_meta.name,
                    description=(
                        f"Server negotiated {group_meta.name}. Upgrade to the standardized X25519MLKEM768 (0x11ec)."
                    ),
                    remediation=Remediation(
                        summary="Upgrade TLS library to support NIST FIPS 203 X25519MLKEM768.",
                        snippet="ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                        reference="NIST FIPS 203",
                    ),
                )
            )
        else:
            result.findings.append(
                Finding(
                    rule_id="TLS-NO-PQC-KEX",
                    title="Classical-only TLS key exchange (HNDL risk)",
                    severity=Severity.HIGH,
                    status=QuantumStatus.VULNERABLE_HNDL,
                    location=result.target,
                    algorithm=group_meta.name,
                    hndl_risk=True,
                    sunset_year=2030,
                    description=(
                        f"Negotiated classical group {group_meta.name}. Recorded TLS sessions "
                        "can be decrypted retrospectively once quantum computers reach scale."
                    ),
                    remediation=Remediation(
                        summary="Enable hybrid ML-KEM-768 + X25519 key exchange on the TLS terminator.",
                        snippet="ssl_protocols TLSv1.3 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                        reference="NIST FIPS 203 / CNSA 2.0",
                    ),
                )
            )

    result.assets.append(
        CryptoAsset(
            name=cipher_meta.name,
            kind=AssetKind.CIPHER,
            location=result.target,
            status=cipher_meta.status,
            family=cipher_meta.family,
            primitive=cipher_meta.primitive,
            nist_level=cipher_meta.nist_level,
        )
    )
    if cipher_meta.status == QuantumStatus.BROKEN:
        result.findings.append(
            Finding(
                rule_id="TLS-WEAK-CIPHER",
                title="Broken TLS cipher suite negotiated",
                severity=Severity.CRITICAL,
                status=QuantumStatus.BROKEN,
                location=result.target,
                algorithm=cipher_meta.name,
                hndl_risk=True,
                description=f"Cipher suite {cipher_meta.name} is classically weak.",
                remediation=Remediation(
                    summary="Restrict to 256-bit AEAD suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256).",
                ),
            )
        )
    elif cipher_meta.status == QuantumStatus.TRANSITIONAL:
        result.findings.append(
            Finding(
                rule_id="TLS-SYM-128",
                title="128-bit symmetric cipher (reduced Grover margin)",
                severity=Severity.LOW,
                status=QuantumStatus.TRANSITIONAL,
                location=result.target,
                algorithm=cipher_meta.name,
                description=(
                    f"Negotiated {cipher_meta.name}. Prefer 256-bit AES-GCM or ChaCha20-Poly1305 for CNSA 2.0 margin."
                ),
                remediation=Remediation(
                    summary="Prioritize TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256.",
                    reference="CNSA 2.0",
                ),
            )
        )

    if cert is not None:
        result.metadata["cert_subject"] = cert.subject
        result.metadata["cert_issuer"] = cert.issuer
        if cert.not_after:
            result.metadata["cert_expires"] = cert.not_after[:10]
        result.metadata["cert_key"] = (
            f"{cert.public_key_algorithm}-{cert.key_bits}"
            if cert.key_bits and cert.public_key_algorithm == "RSA"
            else cert.public_key_algorithm
        )
        cert_asset, cert_findings = evaluate_certificate(cert, location=result.target)
        result.assets.append(cert_asset)
        result.findings.extend(cert_findings)

    return finalize_target_result(result, pqc_kex_present=pqc_kex_present)
