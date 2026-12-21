from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from pqprobe.utils.registry import lookup_oid_name

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----"
)

_CURVE_BITS: dict[str, int] = {
    "secp256r1": 256,
    "secp256k1": 256,
    "secp384r1": 384,
    "secp521r1": 521,
}


class ASN1Error(ValueError):
    """Raised when DER bytes cannot be decoded cleanly."""


@dataclass(frozen=True, slots=True)
class ASN1Node:
    tag: int
    value: bytes


@dataclass(frozen=True, slots=True)
class ParsedCertificate:
    subject: str
    issuer: str
    public_key_algorithm: str
    public_key_oid: str
    key_bits: int | None
    curve: str | None
    signature_oid: str
    signature_algorithm: str
    not_before: str | None
    not_after: str | None
    is_expired: bool


def read_tlv(data: bytes | memoryview, offset: int = 0) -> tuple[ASN1Node, int]:
    end = len(data)
    if offset >= end:
        raise ASN1Error("unexpected end of DER input")
    tag = data[offset]
    offset += 1
    if offset >= end:
        raise ASN1Error("truncated DER length")

    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ASN1Error("indefinite length not supported in DER")
    else:
        num_octets = first_len & 0x7F
        if num_octets > 4 or offset + num_octets > end:
            raise ASN1Error("invalid DER length encoding")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets

    if offset + length > end:
        raise ASN1Error("DER element exceeds buffer")
    val = bytes(data[offset : offset + length])
    return ASN1Node(tag=tag, value=val), offset + length


def iter_children(value: bytes) -> list[ASN1Node]:
    nodes: list[ASN1Node] = []
    pos = 0
    end = len(value)
    while pos < end:
        node, pos = read_tlv(value, pos)
        nodes.append(node)
    return nodes


def decode_oid(raw: bytes) -> str:
    if not raw:
        raise ASN1Error("empty OID")
    first = raw[0]
    arcs = [first // 40, first % 40]
    acc = 0
    for byte in raw[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            arcs.append(acc)
            acc = 0
    return ".".join(str(a) for a in arcs)


def _decode_time(node: ASN1Node) -> tuple[str | None, datetime | None]:
    text = node.value.decode("ascii", errors="ignore")
    try:
        if node.tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            dt = datetime(
                year,
                int(text[2:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                tzinfo=timezone.utc,
            )
            return dt.isoformat(), dt
        if node.tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
            dt = datetime(
                int(text[0:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
                tzinfo=timezone.utc,
            )
            return dt.isoformat(), dt
    except (ValueError, IndexError):
        return None, None
    return None, None


def _decode_dn(seq_bytes: bytes) -> str:
    parts: list[str] = []
    for rdn in iter_children(seq_bytes):
        if rdn.tag != 0x31:
            continue
        for atv in iter_children(rdn.value):
            items = iter_children(atv.value)
            if len(items) < 2 or items[0].tag != 0x06:
                continue
            key = lookup_oid_name(decode_oid(items[0].value))
            val = items[1].value.decode("utf-8", errors="replace")
            if key in ("CN", "O", "OU"):
                parts.append(f"{key}={val}")
    return ", ".join(parts) if parts else "(unnamed)"


def _parse_spki(spki_bytes: bytes) -> tuple[str, str, int | None, str | None]:
    fields = iter_children(spki_bytes)
    if len(fields) < 2 or fields[0].tag != 0x30 or fields[1].tag != 0x03:
        raise ASN1Error("malformed SubjectPublicKeyInfo")

    alg_items = iter_children(fields[0].value)
    if not alg_items or alg_items[0].tag != 0x06:
        raise ASN1Error("missing SPKI algorithm OID")

    alg_oid = decode_oid(alg_items[0].value)
    alg_name = lookup_oid_name(alg_oid)
    bit_payload = fields[1].value[1:] if fields[1].value else b""

    if alg_oid == "1.2.840.113549.1.1.1":  # RSA
        bits = _parse_rsa_bits(bit_payload)
        return "RSA", alg_oid, bits, None

    if alg_oid == "1.2.840.10045.2.1":  # EC
        curve = None
        if len(alg_items) >= 2 and alg_items[1].tag == 0x06:
            curve = lookup_oid_name(decode_oid(alg_items[1].value))
        bits = _CURVE_BITS.get(curve or "")
        label = f"ECDSA-{curve}" if curve else "ECDSA"
        return label, alg_oid, bits, curve

    if alg_oid == "1.3.101.112":
        return "Ed25519", alg_oid, 256, "ed25519"
    if alg_oid == "1.3.101.113":
        return "Ed448", alg_oid, 456, "ed448"

    return alg_name, alg_oid, len(bit_payload) * 8 if bit_payload else None, None


def _parse_rsa_bits(der_pubkey: bytes) -> int | None:
    try:
        seq, _ = read_tlv(der_pubkey, 0)
        if seq.tag != 0x30:
            return None
        parts = iter_children(seq.value)
        if not parts or parts[0].tag != 0x02:
            return None
        modulus = int.from_bytes(parts[0].value, "big", signed=False)
        return modulus.bit_length()
    except ASN1Error:
        return None


def parse_certificate_der(der: bytes) -> ParsedCertificate:
    root, _ = read_tlv(der, 0)
    if root.tag != 0x30:
        raise ASN1Error("certificate root is not a SEQUENCE")

    cert_fields = iter_children(root.value)
    if len(cert_fields) < 2 or cert_fields[0].tag != 0x30:
        raise ASN1Error("missing TBSCertificate")

    tbs = iter_children(cert_fields[0].value)
    idx = 1 if (tbs and tbs[0].tag == 0xA0) else 0  # optional explicit version [0]
    if len(tbs) < idx + 6:
        raise ASN1Error("incomplete TBSCertificate")

    # tbs[idx]=serial, idx+1=signatureAlg, idx+2=issuer, idx+3=validity, idx+4=subject, idx+5=spki
    sig_items = iter_children(tbs[idx + 1].value)
    sig_oid = decode_oid(sig_items[0].value) if (sig_items and sig_items[0].tag == 0x06) else ""
    sig_name = lookup_oid_name(sig_oid) if sig_oid else "unknown"

    issuer = _decode_dn(tbs[idx + 2].value)
    validity = iter_children(tbs[idx + 3].value)
    not_before_str, _ = _decode_time(validity[0]) if len(validity) >= 1 else (None, None)
    not_after_str, not_after_dt = _decode_time(validity[1]) if len(validity) >= 2 else (None, None)
    is_expired = bool(not_after_dt and not_after_dt < datetime.now(timezone.utc))

    subject = _decode_dn(tbs[idx + 4].value)
    pub_alg, pub_oid, key_bits, curve = _parse_spki(tbs[idx + 5].value)

    return ParsedCertificate(
        subject=subject,
        issuer=issuer,
        public_key_algorithm=pub_alg,
        public_key_oid=pub_oid,
        key_bits=key_bits,
        curve=curve,
        signature_oid=sig_oid,
        signature_algorithm=sig_name,
        not_before=not_before_str,
        not_after=not_after_str,
        is_expired=is_expired,
    )


def parse_certificates_pem(pem_text: str) -> list[ParsedCertificate]:
    certs: list[ParsedCertificate] = []
    for match in _PEM_CERT_RE.finditer(pem_text):
        try:
            der = base64.b64decode(match.group(1), validate=False)
            certs.append(parse_certificate_der(der))
        except (ValueError, ASN1Error):
            continue
    return certs
