from __future__ import annotations

import unittest

from pqprobe.models.crypto import Finding
from pqprobe.models.enums import QuantumStatus, Severity
from pqprobe.services.scoring import compute_score
from pqprobe.utils.network import parse_target
from pqprobe.utils.registry import (
    classify_cipher,
    classify_public_key,
    classify_ssh_kex,
    classify_tls_group,
)


class RegistryAndScoringTests(unittest.TestCase):
    def test_tls_group_classification(self) -> None:
        self.assertEqual(classify_tls_group(0x11EC).name, "X25519MLKEM768")
        self.assertEqual(classify_tls_group(0x11EC).status, QuantumStatus.SAFE)
        self.assertEqual(classify_tls_group(0x6399).status, QuantumStatus.TRANSITIONAL)
        self.assertEqual(classify_tls_group(0x001D).status, QuantumStatus.VULNERABLE_HNDL)

    def test_ssh_kex_classification(self) -> None:
        self.assertEqual(classify_ssh_kex("mlkem768x25519-sha256").status, QuantumStatus.SAFE)
        self.assertEqual(
            classify_ssh_kex("sntrup761x25519-sha512@openssh.com").status,
            QuantumStatus.SAFE,
        )
        self.assertEqual(classify_ssh_kex("curve25519-sha256").status, QuantumStatus.VULNERABLE_HNDL)
        self.assertEqual(classify_ssh_kex("diffie-hellman-group1-sha1").status, QuantumStatus.BROKEN)

    def test_cipher_and_pubkey_classification(self) -> None:
        self.assertEqual(classify_cipher("TLS_AES_256_GCM_SHA384").status, QuantumStatus.SAFE)
        self.assertEqual(classify_cipher("TLS_AES_128_GCM_SHA256").status, QuantumStatus.TRANSITIONAL)
        self.assertEqual(classify_cipher("3des-cbc").status, QuantumStatus.BROKEN)

        self.assertEqual(classify_public_key("RSA", bits=1024).status, QuantumStatus.BROKEN)
        self.assertEqual(classify_public_key("RSA", bits=2048).status, QuantumStatus.VULNERABLE_AUTH)
        self.assertEqual(
            classify_public_key("ML-DSA-65", oid="2.16.840.1.101.3.4.3.18").status,
            QuantumStatus.SAFE,
        )

    def test_scoring_caps_when_no_pqc_kex(self) -> None:
        score, grade = compute_score([], pqc_kex_present=False)
        self.assertEqual(score, 75)
        self.assertEqual(grade, "B")

        score_safe, grade_safe = compute_score([], pqc_kex_present=True)
        self.assertEqual(score_safe, 100)
        self.assertEqual(grade_safe, "A+")

    def test_scoring_applies_severity_penalties(self) -> None:
        findings = [
            Finding(
                rule_id="TLS-NO-PQC-KEX",
                title="Classical KEX",
                severity=Severity.HIGH,
                status=QuantumStatus.VULNERABLE_HNDL,
                location="example.com:443",
                description="test",
            ),
            Finding(
                rule_id="CERT-WEAK-KEY",
                title="RSA-1024",
                severity=Severity.CRITICAL,
                status=QuantumStatus.BROKEN,
                location="example.com:443",
                description="test",
            ),
        ]
        score, grade = compute_score(findings, pqc_kex_present=False)
        self.assertEqual(score, 50)
        self.assertEqual(grade, "D")

    def test_target_parsing(self) -> None:
        ep = parse_target("https://example.com:8443/path", default_port=443)
        self.assertEqual((ep.host, ep.port), ("example.com", 8443))

        ep6 = parse_target("[::1]:2222", default_port=22)
        self.assertEqual((ep6.host, ep6.port), ("::1", 2222))

        with self.assertRaises(ValueError):
            parse_target("bad host;rm -rf /", default_port=443)
        with self.assertRaises(ValueError):
            parse_target("example.com:99999", default_port=443)


if __name__ == "__main__":
    unittest.main()
