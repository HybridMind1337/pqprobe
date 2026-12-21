from __future__ import annotations

import base64
import unittest

from pqprobe.utils.asn1 import parse_certificate_der, parse_certificates_pem
from pqprobe.utils.binary import pack_u32
from pqprobe.utils.ssh_keys import parse_openssh_pubkey, peek_pem_label


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes((length,))
    enc = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(enc),)) + enc


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes((tag,)) + _der_len(len(content)) + content


def _oid(dotted: str) -> bytes:
    arcs = [int(x) for x in dotted.split(".")]
    out = bytearray((arcs[0] * 40 + arcs[1],))
    for arc in arcs[2:]:
        chunks = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunks.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunks))
    return _tlv(0x06, bytes(out))


def make_synthetic_x509_der(
    cn: str = "demo.example.com",
    rsa_bits: int = 2048,
    sig_oid: str = "1.2.840.113549.1.1.11",
    not_after_utc: bytes = b"300101000000Z",
) -> bytes:
    """Build a minimal valid DER X.509 v3 certificate for deterministic testing."""
    version = _tlv(0xA0, _tlv(0x02, b"\x02"))
    serial = _tlv(0x02, b"\x01")
    sig_alg = _tlv(0x30, _oid(sig_oid) + _tlv(0x05, b""))
    dn = _tlv(0x30, _tlv(0x31, _tlv(0x30, _oid("2.5.4.3") + _tlv(0x0C, cn.encode()))))
    validity = _tlv(0x30, _tlv(0x17, b"240101000000Z") + _tlv(0x17, not_after_utc))

    modulus_bytes = (1 << (rsa_bits - 1)).to_bytes((rsa_bits + 7) // 8, "big")
    rsa_pub_seq = _tlv(0x30, _tlv(0x02, b"\x00" + modulus_bytes) + _tlv(0x02, b"\x01\x00\x01"))
    spki = _tlv(
        0x30,
        _tlv(0x30, _oid("1.2.840.113549.1.1.1") + _tlv(0x05, b""))
        + _tlv(0x03, b"\x00" + rsa_pub_seq),
    )
    tbs = _tlv(0x30, version + serial + sig_alg + dn + validity + dn + spki)
    return _tlv(0x30, tbs + sig_alg + _tlv(0x03, b"\x00\x01\x02"))


def make_synthetic_ssh_rsa_pubkey(bits: int = 2048) -> str:
    alg = b"ssh-rsa"
    exp = b"\x01\x00\x01"
    mod = b"\x00" + (1 << (bits - 1)).to_bytes((bits + 7) // 8, "big")
    blob = pack_u32(len(alg)) + alg + pack_u32(len(exp)) + exp + pack_u32(len(mod)) + mod
    return f"ssh-rsa {base64.b64encode(blob).decode('ascii')} test@linux"


class ASN1AndSSHKeyTests(unittest.TestCase):
    def test_parse_synthetic_rsa_certificate_der_and_pem(self) -> None:
        der = make_synthetic_x509_der(cn="api.internal", rsa_bits=2048)
        cert = parse_certificate_der(der)
        self.assertEqual(cert.subject, "CN=api.internal")
        self.assertEqual(cert.public_key_algorithm, "RSA")
        self.assertEqual(cert.key_bits, 2048)
        self.assertEqual(cert.signature_algorithm, "sha256WithRSAEncryption")
        self.assertFalse(cert.is_expired)

        pem = (
            "-----BEGIN CERTIFICATE-----\n"
            + base64.encodebytes(der).decode("ascii")
            + "-----END CERTIFICATE-----\n"
        )
        certs = parse_certificates_pem(pem)
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0].key_bits, 2048)

    def test_parse_expired_weak_certificate(self) -> None:
        der = make_synthetic_x509_der(
            cn="legacy.local",
            rsa_bits=1024,
            sig_oid="1.2.840.113549.1.1.5",
            not_after_utc=b"200101000000Z",
        )
        cert = parse_certificate_der(der)
        self.assertEqual(cert.key_bits, 1024)
        self.assertEqual(cert.signature_algorithm, "sha1WithRSAEncryption")
        self.assertTrue(cert.is_expired)

    def test_parse_openssh_rsa_and_ed25519_pubkeys(self) -> None:
        rsa_line = make_synthetic_ssh_rsa_pubkey(bits=4096)
        parsed = parse_openssh_pubkey(rsa_line)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.algorithm, "RSA")
        self.assertEqual(parsed.bits, 4096)

        ed_blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"\x11" * 32).decode()
        parsed_ed = parse_openssh_pubkey(f'no-pty ssh-ed25519 {ed_blob} ops@host')
        self.assertIsNotNone(parsed_ed)
        assert parsed_ed is not None
        self.assertEqual(parsed_ed.algorithm, "Ed25519")
        self.assertEqual(parsed_ed.bits, 256)

    def test_peek_pem_label_skips_private_keys(self) -> None:
        self.assertEqual(peek_pem_label("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"), "OPENSSH PRIVATE KEY")
        self.assertEqual(peek_pem_label("-----BEGIN CERTIFICATE-----\nabc"), "CERTIFICATE")


if __name__ == "__main__":
    unittest.main()
