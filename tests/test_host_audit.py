from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from pqprobe.services.host_audit import audit_linux_host
from test_asn1_and_ssh_keys import make_synthetic_ssh_rsa_pubkey, make_synthetic_x509_der


class HostAuditTests(unittest.TestCase):
    def test_vulnerable_linux_rootfs_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # SSH config & keys
            ssh_dir = root / "etc" / "ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "sshd_config").write_text(
                "Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\nCiphers 3des-cbc,aes128-ctr\n",
                encoding="utf-8",
            )
            (ssh_dir / "ssh_host_rsa_key.pub").write_text(
                make_synthetic_ssh_rsa_pubkey(bits=1024) + "\n",
                encoding="utf-8",
            )

            # Nginx config
            ng_dir = root / "etc" / "nginx" / "conf.d"
            ng_dir.mkdir(parents=True)
            (ng_dir / "site.conf").write_text(
                "server {\n  ssl_protocols TLSv1.1 TLSv1.2;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n",
                encoding="utf-8",
            )

            # WireGuard config (peer without PSK)
            wg_dir = root / "etc" / "wireguard"
            wg_dir.mkdir(parents=True)
            (wg_dir / "wg0.conf").write_text(
                "[Interface]\nPrivateKey = REDACTED_NEVER_LOGGED\n\n[Peer]\nPublicKey = ABC\nAllowedIPs = 10.0.0.2/32\n",
                encoding="utf-8",
            )

            # Local certificate + private key (private key must be skipped)
            cert_dir = root / "etc" / "ssl" / "localcerts"
            cert_dir.mkdir(parents=True)
            der = make_synthetic_x509_der(cn="prod.internal", rsa_bits=2048)
            pem = (
                "-----BEGIN CERTIFICATE-----\n"
                + base64.encodebytes(der).decode("ascii")
                + "-----END CERTIFICATE-----\n"
            )
            (cert_dir / "prod.pem").write_text(pem, encoding="utf-8")
            (cert_dir / "secret.pem").write_text(
                "-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----\n",
                encoding="utf-8",
            )

            res = audit_linux_host(root=root)

        self.assertIsNone(res.error)
        self.assertFalse(res.pqc_ready)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("HOST-SSH-NO-PQC-KEX", rule_ids)
        self.assertIn("HOST-SSH-WEAK-KEX", rule_ids)
        self.assertIn("HOST-SSH-WEAK-KEY", rule_ids)
        self.assertIn("HOST-NGINX-LEGACY-TLS", rule_ids)
        self.assertIn("HOST-NGINX-NO-PQC-CURVE", rule_ids)
        self.assertIn("VPN-WG-NO-PSK", rule_ids)
        self.assertIn("CERT-CLASSICAL-AUTH", rule_ids)
        # Ensure private key material never appears in serialized output
        serialized = str(res.to_dict())
        self.assertNotIn("TOPSECRET", serialized)
        self.assertNotIn("REDACTED_NEVER_LOGGED", serialized)

    def test_hardened_pqc_linux_rootfs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ssh_dir = root / "etc" / "ssh" / "sshd_config.d"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "99-pqc.conf").write_text(
                "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n"
                "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n",
                encoding="utf-8",
            )
            ng_dir = root / "etc" / "nginx" / "conf.d"
            ng_dir.mkdir(parents=True)
            (ng_dir / "tls.conf").write_text(
                "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
                encoding="utf-8",
            )
            wg_dir = root / "etc" / "wireguard"
            wg_dir.mkdir(parents=True)
            (wg_dir / "wg0.conf").write_text(
                "[Peer]\nPublicKey = ABC\nPresharedKey = SOME_PSK\n",
                encoding="utf-8",
            )
            res = audit_linux_host(root=root)

        self.assertTrue(res.pqc_ready)
        self.assertEqual(res.score, 100)
        self.assertEqual(res.findings, [])


if __name__ == "__main__":
    unittest.main()
