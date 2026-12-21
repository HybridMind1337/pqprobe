from __future__ import annotations

from pathlib import Path

from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity
from pqprobe.utils.fs import display_path, iter_files_safe, read_text_bounded, resolve_under_root
from pqprobe.utils.registry import classify_cipher


def _audit_wireguard(root: Path) -> tuple[list[CryptoAsset], list[Finding], bool, int]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    all_peers_have_psk = False
    peer_total = 0
    peers_without_psk = 0

    wg_dir = resolve_under_root(root, "/etc/wireguard")
    for cfg in iter_files_safe(wg_dir, suffixes=(".conf",), max_files=50):
        text = read_text_bounded(cfg, max_bytes=128 * 1024)
        if not text:
            continue
        loc = display_path(cfg, root)
        in_peer = False
        peer_idx = 0
        peer_has_psk = False

        def flush_peer() -> None:
            nonlocal peers_without_psk
            if not in_peer:
                return
            status = QuantumStatus.SAFE if peer_has_psk else QuantumStatus.VULNERABLE_HNDL
            assets.append(
                CryptoAsset(
                    name="WireGuard-Noise-IKpsk2" if peer_has_psk else "WireGuard-Noise-IK",
                    kind=AssetKind.VPN_TUNNEL,
                    location=f"{loc}#peer-{peer_idx}",
                    status=status,
                    family="Noise-Curve25519+PSK" if peer_has_psk else "Curve25519",
                    primitive="key-agree",
                    nist_level=5 if peer_has_psk else 0,
                )
            )
            if not peer_has_psk:
                peers_without_psk += 1
                findings.append(
                    Finding(
                        rule_id="VPN-WG-NO-PSK",
                        title="WireGuard peer missing symmetric PresharedKey (HNDL risk)",
                        severity=Severity.HIGH,
                        status=QuantumStatus.VULNERABLE_HNDL,
                        location=f"{loc}#peer-{peer_idx}",
                        algorithm="Curve25519",
                        hndl_risk=True,
                        sunset_year=2030,
                        description=(
                            f"Peer #{peer_idx} in {loc} relies solely on Curve25519 without a PresharedKey. "
                            "WireGuard mixes a 256-bit PresharedKey into the handshake specifically for post-quantum security."
                        ),
                        remediation=Remediation(
                            summary="Generate a unique 256-bit PresharedKey per peer and add it to both endpoints.",
                            snippet="wg genpsk\n# Add under [Peer]: PresharedKey = <generated-key>",
                            reference="WireGuard Whitepaper Section 5.4",
                        ),
                    )
                )

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            low = line.lower()
            if low == "[peer]":
                flush_peer()
                in_peer = True
                peer_idx += 1
                peer_total += 1
                peer_has_psk = False
            elif low.startswith("[") and low.endswith("]"):
                flush_peer()
                in_peer = False
            elif in_peer and low.startswith("presharedkey") and "=" in line:
                # Never retain or log the key value; only verify a non-empty value is present.
                val = line.split("=", 1)[1].strip()
                if val:
                    peer_has_psk = True

        flush_peer()

    if peer_total > 0 and peers_without_psk == 0:
        all_peers_have_psk = True
    return assets, findings, all_peers_have_psk, peer_total


def _audit_openvpn(root: Path) -> tuple[list[CryptoAsset], list[Finding], int]:
    assets: list[CryptoAsset] = []
    findings: list[Finding] = []
    configs = 0

    ovpn_dir = resolve_under_root(root, "/etc/openvpn")
    for cfg in iter_files_safe(ovpn_dir, suffixes=(".conf", ".ovpn"), max_files=50):
        text = read_text_bounded(cfg, max_bytes=128 * 1024)
        if not text:
            continue
        configs += 1
        loc = display_path(cfg, root)
        has_tls_crypt = False
        ciphers: list[str] = []

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            key = parts[0].lower()
            if key in ("tls-crypt", "tls-crypt-v2"):
                has_tls_crypt = True
            elif key in ("cipher", "data-ciphers") and len(parts) >= 2:
                ciphers.extend(c.strip() for c in parts[1].split(":") if c.strip())

        assets.append(
            CryptoAsset(
                name="OpenVPN-tls-crypt" if has_tls_crypt else "OpenVPN-TLS",
                kind=AssetKind.VPN_TUNNEL,
                location=loc,
                status=QuantumStatus.SAFE if has_tls_crypt else QuantumStatus.VULNERABLE_HNDL,
                family="OpenVPN",
                primitive="protocol",
            )
        )

        if not has_tls_crypt:
            findings.append(
                Finding(
                    rule_id="VPN-OVPN-NO-TLS-CRYPT",
                    title="OpenVPN config missing tls-crypt symmetric control-channel protection",
                    severity=Severity.MEDIUM,
                    status=QuantumStatus.VULNERABLE_HNDL,
                    location=loc,
                    algorithm="OpenVPN-TLS",
                    hndl_risk=True,
                    description=(
                        f"{loc} does not use tls-crypt or tls-crypt-v2 to wrap the TLS handshake "
                        "with a 256-bit pre-shared key."
                    ),
                    remediation=Remediation(
                        summary="Enable tls-crypt-v2 or tls-crypt to add symmetric post-quantum resistance to handshakes.",
                        snippet="openvpn --genkey tls-crypt-v2-server /etc/openvpn/server-tls-crypt-v2.key",
                    ),
                )
            )

        for cipher in ciphers:
            cmeta = classify_cipher(cipher)
            if cmeta.status == QuantumStatus.BROKEN:
                findings.append(
                    Finding(
                        rule_id="VPN-OVPN-WEAK-CIPHER",
                        title="OpenVPN permits weak symmetric cipher",
                        severity=Severity.CRITICAL,
                        status=QuantumStatus.BROKEN,
                        location=loc,
                        algorithm=cipher,
                        description=f"Insecure cipher {cipher} configured in {loc}.",
                        remediation=Remediation(
                            summary="Set data-ciphers to AES-256-GCM:CHACHA20-POLY1305.",
                            snippet="data-ciphers AES-256-GCM:CHACHA20-POLY1305",
                        ),
                    )
                )

    return assets, findings, configs


def audit_host_vpn(root: Path) -> tuple[list[CryptoAsset], list[Finding], dict[str, object], bool]:
    wg_assets, wg_findings, wg_pqc, wg_peers = _audit_wireguard(root)
    ov_assets, ov_findings, ov_configs = _audit_openvpn(root)
    meta: dict[str, object] = {
        "wireguard_peers": wg_peers,
        "openvpn_configs": ov_configs,
    }
    return wg_assets + ov_assets, wg_findings + ov_findings, meta, wg_pqc
