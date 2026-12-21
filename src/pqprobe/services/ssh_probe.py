from __future__ import annotations

import re
from dataclasses import dataclass

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity, TargetType
from pqprobe.models.report import TargetResult
from pqprobe.services.scoring import finalize_target_result
from pqprobe.utils.binary import BufferReader, DecodeError
from pqprobe.utils.network import TargetEndpoint, open_tcp, recv_exact, recv_line
from pqprobe.utils.registry import classify_cipher, classify_public_key, classify_ssh_kex, classify_ssh_mac

_CLIENT_BANNER = b"SSH-2.0-pqprobe_0.1\r\n"
_MSG_KEXINIT = 20
_MAX_SSH_PACKET = 65536
_OPENSSH_VER_RE = re.compile(r"OpenSSH_(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class SSHKexInit:
    banner: str
    kex_algorithms: list[str]
    host_key_algorithms: list[str]
    ciphers_c2s: list[str]
    ciphers_s2c: list[str]
    macs_c2s: list[str]


def parse_kexinit_payload(payload: bytes, banner: str) -> SSHKexInit:
    """Parse RFC 4253 SSH_MSG_KEXINIT payload starting at the message-type byte."""
    r = BufferReader(payload)
    msg_type = r.read_u8()
    if msg_type != _MSG_KEXINIT:
        raise DecodeError(f"expected SSH_MSG_KEXINIT (20), got {msg_type}")
    r.skip(16)  # 16-byte cookie
    kex = r.read_ssh_namelist()
    host_keys = r.read_ssh_namelist()
    ciphers_c2s = r.read_ssh_namelist()
    ciphers_s2c = r.read_ssh_namelist()
    macs_c2s = r.read_ssh_namelist()
    return SSHKexInit(
        banner=banner,
        kex_algorithms=kex,
        host_key_algorithms=host_keys,
        ciphers_c2s=ciphers_c2s,
        ciphers_s2c=ciphers_s2c,
        macs_c2s=macs_c2s,
    )


def _read_ssh_kexinit(host: str, port: int, timeout: float) -> SSHKexInit:
    with open_tcp(host, port, timeout) as sock:
        banner = ""
        for _ in range(16):
            line = recv_line(sock, max_bytes=512).decode("ascii", errors="replace").strip()
            if not line:
                break
            if line.startswith("SSH-"):
                banner = line
                break
        if not banner:
            raise DecodeError("peer did not send an SSH identification string")

        sock.sendall(_CLIENT_BANNER)

        pkt_len = int.from_bytes(recv_exact(sock, 4, max_length=4), "big")
        if pkt_len < 2 or pkt_len > _MAX_SSH_PACKET:
            raise DecodeError(f"invalid SSH packet length: {pkt_len}")
        body = recv_exact(sock, pkt_len, max_length=_MAX_SSH_PACKET)
        pad_len = body[0]
        payload_end = pkt_len - pad_len
        if payload_end <= 1:
            raise DecodeError("malformed SSH packet padding")
        return parse_kexinit_payload(body[1:payload_end], banner=banner)


def _openssh_version(banner: str) -> tuple[int, int] | None:
    match = _OPENSSH_VER_RE.search(banner)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def probe_ssh(endpoint: TargetEndpoint, timeout: float = 5.0) -> TargetResult:
    result = TargetResult(target=endpoint.label, target_type=TargetType.SSH)
    try:
        kexinit = _read_ssh_kexinit(endpoint.host, endpoint.port, timeout)
    except (OSError, EOFError, DecodeError, ValueError) as exc:
        result.error = f"SSH probe failed: {exc}"
        result.score = 0
        result.grade = "F"
        return result

    return evaluate_ssh_kexinit(result, kexinit)


def evaluate_ssh_kexinit(result: TargetResult, kexinit: SSHKexInit) -> TargetResult:
    pqc_kex: list[str] = []
    broken_kex: list[str] = []

    for alg in kexinit.kex_algorithms:
        meta = classify_ssh_kex(alg)
        result.assets.append(
            CryptoAsset(
                name=meta.name,
                kind=AssetKind.KEY_EXCHANGE,
                location=result.target,
                status=meta.status,
                family=meta.family,
                primitive=meta.primitive,
                nist_level=meta.nist_level,
                oid=meta.oid,
                standard=meta.standard,
            )
        )
        if meta.status == QuantumStatus.SAFE:
            pqc_kex.append(alg)
        elif meta.status == QuantumStatus.BROKEN:
            broken_kex.append(alg)

    preferred_kex = kexinit.kex_algorithms[0] if kexinit.kex_algorithms else ""
    result.assets.append(
        CryptoAsset(
            name="SSH 2.0",
            kind=AssetKind.PROTOCOL,
            location=result.target,
            status=QuantumStatus.SAFE if pqc_kex else QuantumStatus.VULNERABLE_HNDL,
            family="SSH",
            primitive="protocol",
        )
    )
    result.metadata = {
        "banner": kexinit.banner,
        "preferred_kex": preferred_kex,
        "pqc_kex": pqc_kex,
        "kex_count": len(kexinit.kex_algorithms),
        "host_keys": kexinit.host_key_algorithms,
    }

    if not pqc_kex:
        ver = _openssh_version(kexinit.banner)
        upgrade_note = (
            "Upgrade to OpenSSH 9.9+ (10.0+ makes mlkem768x25519-sha256 default)."
            if (ver is None or ver < (9, 9))
            else "Enable mlkem768x25519-sha256 in /etc/ssh/sshd_config."
        )
        result.findings.append(
            Finding(
                rule_id="SSH-NO-PQC-KEX",
                title="No post-quantum SSH key exchange offered (HNDL risk)",
                severity=Severity.HIGH,
                status=QuantumStatus.VULNERABLE_HNDL,
                location=result.target,
                algorithm=preferred_kex or "classical-kex",
                hndl_risk=True,
                sunset_year=2030,
                description=(
                    f"Server ({kexinit.banner}) only advertises classical KEX algorithms. "
                    "Captured SSH sessions are exposed to Harvest-Now-Decrypt-Later."
                ),
                remediation=Remediation(
                    summary=upgrade_note,
                    snippet=(
                        "# /etc/ssh/sshd_config.d/99-pqc.conf\n"
                        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"
                    ),
                    reference="OpenSSH 9.9+ / NIST FIPS 203",
                ),
            )
        )
    elif preferred_kex not in pqc_kex:
        result.findings.append(
            Finding(
                rule_id="SSH-PQC-NOT-PREFERRED",
                title="Post-quantum SSH KEX supported but not prioritized first",
                severity=Severity.LOW,
                status=QuantumStatus.TRANSITIONAL,
                location=result.target,
                algorithm=preferred_kex,
                description=(
                    f"Server offers PQC KEX ({', '.join(pqc_kex)}), but advertises "
                    f"classical {preferred_kex} first."
                ),
                remediation=Remediation(
                    summary="Place mlkem768x25519-sha256 first in KexAlgorithms.",
                    snippet="KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                ),
            )
        )

    if broken_kex:
        result.findings.append(
            Finding(
                rule_id="SSH-WEAK-KEX",
                title="Broken SHA-1 / Oakley group-1 SSH KEX enabled",
                severity=Severity.CRITICAL,
                status=QuantumStatus.BROKEN,
                location=result.target,
                algorithm=", ".join(broken_kex[:3]),
                hndl_risk=True,
                description=f"Server still accepts classically weak KEX: {', '.join(broken_kex)}.",
                remediation=Remediation(
                    summary="Remove all SHA-1 and group1 KEX algorithms from sshd_config.",
                    snippet="KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                ),
            )
        )

    # Host key algorithms
    if "ssh-rsa" in kexinit.host_key_algorithms or "ssh-dss" in kexinit.host_key_algorithms:
        bad_hk = [a for a in ("ssh-rsa", "ssh-dss") if a in kexinit.host_key_algorithms]
        result.findings.append(
            Finding(
                rule_id="SSH-LEGACY-HOSTKEY",
                title="Legacy SHA-1/DSA SSH host key algorithm enabled",
                severity=Severity.HIGH,
                status=QuantumStatus.BROKEN,
                location=result.target,
                algorithm=", ".join(bad_hk),
                description=f"Server advertises deprecated host key algorithms: {', '.join(bad_hk)}.",
                remediation=Remediation(
                    summary="Restrict HostKeyAlgorithms to ssh-ed25519 and rsa-sha2-512.",
                    snippet="HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
                ),
            )
        )

    for hk in kexinit.host_key_algorithms:
        hk_meta = classify_public_key(hk)
        result.assets.append(
            CryptoAsset(
                name=hk,
                kind=AssetKind.SIGNATURE,
                location=result.target,
                status=hk_meta.status,
                family=hk_meta.family,
                primitive="signature",
            )
        )

    # Symmetric ciphers
    ciphers = sorted(set(kexinit.ciphers_c2s) | set(kexinit.ciphers_s2c))
    weak_ciphers: list[str] = []
    has_256_cipher = False
    for cipher in ciphers:
        cmeta = classify_cipher(cipher)
        result.assets.append(
            CryptoAsset(
                name=cipher,
                kind=AssetKind.CIPHER,
                location=result.target,
                status=cmeta.status,
                family=cmeta.family,
                primitive=cmeta.primitive,
                nist_level=cmeta.nist_level,
            )
        )
        if cmeta.status == QuantumStatus.BROKEN:
            weak_ciphers.append(cipher)
        elif cmeta.status == QuantumStatus.SAFE:
            has_256_cipher = True

    if weak_ciphers:
        result.findings.append(
            Finding(
                rule_id="SSH-WEAK-CIPHER",
                title="Weak SSH symmetric ciphers advertised",
                severity=Severity.HIGH,
                status=QuantumStatus.BROKEN,
                location=result.target,
                algorithm=", ".join(weak_ciphers[:3]),
                description=f"Server permits legacy SSH ciphers: {', '.join(weak_ciphers)}.",
                remediation=Remediation(
                    summary="Restrict SSH ciphers to 256-bit AEAD algorithms.",
                    snippet="Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                ),
            )
        )
    elif ciphers and not has_256_cipher:
        result.findings.append(
            Finding(
                rule_id="SSH-NO-256-CIPHER",
                title="No 256-bit symmetric SSH cipher available",
                severity=Severity.MEDIUM,
                status=QuantumStatus.TRANSITIONAL,
                location=result.target,
                algorithm=ciphers[0],
                description="Only 128-bit SSH ciphers advertised; 256-bit AEAD is required for CNSA 2.0.",
                remediation=Remediation(
                    summary="Enable aes256-gcm@openssh.com and chacha20-poly1305@openssh.com.",
                    snippet="Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                ),
            )
        )

    # MAC algorithms
    weak_macs: list[str] = []
    for mac in sorted(set(kexinit.macs_c2s)):
        mmeta = classify_ssh_mac(mac)
        result.assets.append(
            CryptoAsset(
                name=mac,
                kind=AssetKind.MAC,
                location=result.target,
                status=mmeta.status,
                family=mmeta.family,
                primitive=mmeta.primitive,
                nist_level=mmeta.nist_level,
            )
        )
        if mmeta.status == QuantumStatus.BROKEN:
            weak_macs.append(mac)

    if weak_macs:
        result.findings.append(
            Finding(
                rule_id="SSH-WEAK-MAC",
                title="Weak SSH MAC algorithms advertised",
                severity=Severity.MEDIUM,
                status=QuantumStatus.BROKEN,
                location=result.target,
                algorithm=", ".join(weak_macs[:3]),
                description=f"Server advertises legacy SSH MAC algorithms: {', '.join(weak_macs)}.",
                remediation=Remediation(
                    summary="Restrict MACs to SHA-256/SHA-512 Encrypt-then-MAC algorithms.",
                    snippet="MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
                ),
            )
        )

    return finalize_target_result(result, pqc_kex_present=bool(pqc_kex))
