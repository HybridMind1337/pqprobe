from __future__ import annotations

import os
import socket
from dataclasses import dataclass

from pqprobe.utils.binary import BufferReader, DecodeError, pack_u16, pack_u24, pack_vec8, pack_vec16

# RFC 8446 Section 4.1.3 special ServerHello.random indicating HelloRetryRequest
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

TLS_CONTENT_ALERT = 21
TLS_CONTENT_HANDSHAKE = 22
TLS_HANDSHAKE_CLIENT_HELLO = 1
TLS_HANDSHAKE_SERVER_HELLO = 2
MAX_TLS_RECORD = 16384 + 2048

TLS_VERSION_NAMES: dict[int, str] = {
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

_DEFAULT_CIPHERS: tuple[int, ...] = (
    0x1302,  # TLS_AES_256_GCM_SHA384
    0x1303,  # TLS_CHACHA20_POLY1305_SHA256
    0x1301,  # TLS_AES_128_GCM_SHA256
    0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xCCA8,  # TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xCCA9,  # TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
)

_DEFAULT_SIG_ALGS: tuple[int, ...] = (
    0x0403,  # ecdsa_secp256r1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0807,  # ed25519
    0x0804,  # rsa_pss_rsae_sha256
    0x0805,  # rsa_pss_rsae_sha384
    0x0806,  # rsa_pss_rsae_sha512
    0x0401,  # rsa_pkcs1_sha256
    0x0501,  # rsa_pkcs1_sha384
)

# Curve25519 generator (u = 9) is a valid non-low-order X25519 public key.
VALID_X25519_SHARE = bytes((9,)) + (b"\x00" * 31)
# All-zero 12-bit coefficients satisfy FIPS 203 modulus check (< 3329);
# layout for X25519MLKEM768 (0x11ec) is ML-KEM-768 ek (1184B) || X25519 (32B).
VALID_X25519MLKEM768_SHARE = (b"\x00" * 1184) + VALID_X25519_SHARE


@dataclass(frozen=True, slots=True)
class ServerHelloInfo:
    tls_version: int
    cipher_suite: int
    selected_group: int | None
    is_hrr: bool


def is_ip_literal(host: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            continue
    return False


def _ext(ext_type: int, payload: bytes) -> bytes:
    return pack_u16(ext_type) + pack_vec16(payload)


def build_client_hello(
    server_name: str,
    groups: tuple[int, ...],
    key_shares: tuple[tuple[int, bytes], ...],
    tls_versions: tuple[int, ...] = (0x0304, 0x0303),
) -> bytes:
    """Build a raw TLS record containing a ClientHello with explicit PQC groups."""
    cipher_bytes = b"".join(pack_u16(c) for c in _DEFAULT_CIPHERS)
    extensions = bytearray()

    if server_name and not is_ip_literal(server_name):
        host_bytes = server_name.encode("idna")
        sni_entry = b"\x00" + pack_vec16(host_bytes)
        extensions.extend(_ext(0x0000, pack_vec16(sni_entry)))

    extensions.extend(_ext(0x002B, pack_vec8(b"".join(pack_u16(v) for v in tls_versions))))
    extensions.extend(_ext(0x000A, pack_vec16(b"".join(pack_u16(g) for g in groups))))
    extensions.extend(_ext(0x000D, pack_vec16(b"".join(pack_u16(s) for s in _DEFAULT_SIG_ALGS))))
    extensions.extend(_ext(0x000B, b"\x01\x00"))
    share_entries = b"".join(pack_u16(gid) + pack_vec16(pub) for gid, pub in key_shares)
    extensions.extend(_ext(0x0033, pack_vec16(share_entries)))

    body = (
        pack_u16(0x0303)
        + os.urandom(32)
        + pack_vec8(os.urandom(32))
        + pack_vec16(cipher_bytes)
        + b"\x01\x00"
        + pack_vec16(bytes(extensions))
    )
    handshake = bytes((TLS_HANDSHAKE_CLIENT_HELLO,)) + pack_u24(len(body)) + body
    return bytes((TLS_CONTENT_HANDSHAKE,)) + pack_u16(0x0301) + pack_vec16(handshake)


def parse_server_hello(handshake_payload: bytes) -> ServerHelloInfo:
    """Parse a ServerHello or HelloRetryRequest handshake body."""
    r = BufferReader(handshake_payload)
    legacy_version = r.read_u16()
    srv_random = r.read_bytes(32)
    is_hrr = srv_random == HRR_RANDOM
    _session_id = r.read_vec8()
    cipher_suite = r.read_u16()
    _compression = r.read_u8()

    negotiated_version = legacy_version
    selected_group: int | None = None

    if r.remaining >= 2:
        ext_buf = BufferReader(r.read_vec16())
        while ext_buf.remaining >= 4:
            ext_type = ext_buf.read_u16()
            ext_data = ext_buf.read_vec16()
            if ext_type == 0x002B and len(ext_data) == 2:
                negotiated_version = int.from_bytes(ext_data, "big")
            elif ext_type == 0x0033 and len(ext_data) >= 2:
                selected_group = int.from_bytes(ext_data[:2], "big")

    return ServerHelloInfo(
        tls_version=negotiated_version,
        cipher_suite=cipher_suite,
        selected_group=selected_group,
        is_hrr=is_hrr,
    )


def parse_handshake_record(content_type: int, payload: bytes) -> ServerHelloInfo | None:
    if content_type == TLS_CONTENT_ALERT:
        return None
    if content_type != TLS_CONTENT_HANDSHAKE or len(payload) < 4:
        raise DecodeError("unexpected TLS record from peer")
    hs_type = payload[0]
    hs_len = (payload[1] << 16) | (payload[2] << 8) | payload[3]
    if hs_type != TLS_HANDSHAKE_SERVER_HELLO or len(payload) < 4 + hs_len:
        raise DecodeError("missing ServerHello in TLS handshake record")
    return parse_server_hello(payload[4 : 4 + hs_len])
