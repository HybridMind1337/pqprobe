from __future__ import annotations

import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from pqprobe.cli import _collect_targets, main
from pqprobe.models.crypto import CryptoAsset
from pqprobe.models.enums import AssetKind, QuantumStatus, TargetType
from pqprobe.models.report import ScanReport, TargetResult
from pqprobe.services.cbom_merge import merge_cboms
from pqprobe.services.host_audit import audit_linux_host
from pqprobe.services.ssh_probe import SSHKexInit, evaluate_ssh_kexinit
from pqprobe.services.tls_probe import probe_tls
from pqprobe.utils.network import TargetEndpoint, expand_target
from pqprobe.utils.starttls import negotiate_starttls
from pqprobe.views.cbom import render_cbom
from test_tls_probe import _make_server_hello_record


def _run_mock_starttls_server(protocol: str, tls_reply: bytes) -> TargetResult:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve() -> None:
        for _ in range(2):
            try:
                srv.settimeout(2.0)
                conn, _ = srv.accept()
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                try:
                    if protocol == "smtp":
                        conn.sendall(b"220 mail.example.test ESMTP\r\n")
                        conn.recv(256)
                        conn.sendall(b"250-mail.example.test\r\n250 STARTTLS\r\n")
                        conn.recv(256)
                        conn.sendall(b"220 Ready to start TLS\r\n")
                    elif protocol == "postgres":
                        req = conn.recv(8)
                        if len(req) == 8:
                            conn.sendall(b"S")
                    elif protocol == "imap":
                        conn.sendall(b"* OK IMAP4rev1 ready\r\n")
                        conn.recv(256)
                        conn.sendall(b"a001 OK Begin TLS\r\n")
                    elif protocol == "pop3":
                        conn.sendall(b"+OK POP3 ready\r\n")
                        conn.recv(256)
                        conn.sendall(b"+OK Begin TLS\r\n")
                    conn.recv(4096)
                    conn.sendall(tls_reply)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        return probe_tls(
            TargetEndpoint(host="127.0.0.1", port=port, raw=f"127.0.0.1:{port}"),
            timeout=2.0,
            starttls=protocol,
        )
    finally:
        srv.close()
        thread.join(timeout=2.0)


class V03FeaturesTests(unittest.TestCase):
    def test_cbom_merge_deduplicates_host_and_code_cboms_and_rewrites_refs(self) -> None:
        host_report = ScanReport(
            tool_version="0.3.0",
            results=[
                TargetResult(
                    target="api.example.com:443",
                    target_type=TargetType.TLS,
                    assets=[
                        CryptoAsset(
                            "X25519MLKEM768",
                            AssetKind.KEY_EXCHANGE,
                            "api.example.com:443",
                            QuantumStatus.SAFE,
                            family="ML-KEM",
                            primitive="kem",
                            nist_level=3,
                            oid="2.16.840.1.101.3.4.4.2",
                        )
                    ],
                )
            ],
        )
        host_cbom = json.loads(render_cbom(host_report))

        # Simulated external code-level scanner CBOM (e.g. QuantumShield)
        code_cbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "version": 1,
            "metadata": {
                "tools": {
                    "components": [{"type": "application", "name": "QuantumShield", "version": "1.0.0"}]
                }
            },
            "components": [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "qs-mlkem-768",
                    "name": "X25519MLKEM768",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "kem",
                            "parameterSetIdentifier": "768",
                            "curve": "curve25519",
                            "nistQuantumSecurityLevel": 3,
                        },
                    },
                    "evidence": {
                        "occurrences": [{"location": "src/tls_client.py", "line": 42}]
                    },
                },
                {
                    "type": "application",
                    "bom-ref": "app-backend",
                    "name": "payments-api",
                },
            ],
            "dependencies": [
                {"ref": "app-backend", "dependsOn": ["qs-mlkem-768"]},
            ],
        }

        merged = merge_cboms([host_cbom, code_cbom], tool_version="0.3.0")
        self.assertEqual(merged["specVersion"], "1.6")
        tool_names = {t["name"] for t in merged["metadata"]["tools"]["components"]}
        self.assertEqual(tool_names, {"pqprobe", "QuantumShield"})

        mlkem_comps = [c for c in merged["components"] if c["name"] == "X25519MLKEM768"]
        self.assertEqual(len(mlkem_comps), 1)
        canon_ref = mlkem_comps[0]["bom-ref"]

        occs = mlkem_comps[0]["evidence"]["occurrences"]
        self.assertEqual(len(occs), 2)
        self.assertIn({"location": "api.example.com:443"}, occs)
        self.assertIn({"location": "src/tls_client.py", "line": 42}, occs)

        # Dependency ref from external CBOM must be rewritten to canonical bom-ref
        dep_map = {d["ref"]: d["dependsOn"] for d in merged["dependencies"]}
        self.assertEqual(dep_map["app-backend"], [canon_ref])

        # CLI merge subcommand round-trip
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "host.cbom.json"
            p2 = Path(tmp) / "code.cbom.json"
            out = Path(tmp) / "merged.cbom.json"
            p1.write_text(json.dumps(host_cbom), encoding="utf-8")
            p2.write_text(json.dumps(code_cbom), encoding="utf-8")
            rc = main(["merge", str(p1), str(p2), "-o", str(out)])
            self.assertEqual(rc, 0)
            out_doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(out_doc["components"]), 2)

    def test_starttls_probing_smtp_imap_pop3_postgres(self) -> None:
        pqc_sh = _make_server_hello_record(cipher_suite=0x1302, group_id=0x11EC)
        for proto in ("smtp", "imap", "pop3", "postgres"):
            res = _run_mock_starttls_server(proto, pqc_sh)
            self.assertIsNone(res.error, f"failed for starttls={proto}: {res.error}")
            self.assertTrue(res.pqc_ready)
            self.assertEqual(res.score, 100)
            self.assertEqual(res.metadata.get("starttls"), proto)
            self.assertEqual(res.metadata.get("key_exchange"), "X25519MLKEM768")

        with socket.socket() as dummy:
            with self.assertRaises(ValueError):
                negotiate_starttls(dummy, "ftp")

    def test_expanded_host_audit_openssl_policy_ipsec_postfix_dovecot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc" / "crypto-policies").mkdir(parents=True)
            (root / "etc" / "crypto-policies" / "config").write_text("LEGACY\n", encoding="utf-8")

            (root / "etc" / "ssl").mkdir(parents=True)
            (root / "etc" / "ssl" / "openssl.cnf").write_text(
                "[system_default_sect]\nMinProtocol = TLSv1.1\nGroups = X25519:prime256v1\n",
                encoding="utf-8",
            )

            (root / "etc" / "swanctl").mkdir(parents=True)
            (root / "etc" / "swanctl" / "swanctl.conf").write_text(
                "connections {\n  site {\n    proposals = aes128-sha1-modp1024\n  }\n}\n",
                encoding="utf-8",
            )

            (root / "etc" / "postfix").mkdir(parents=True)
            (root / "etc" / "postfix" / "main.cf").write_text(
                "smtpd_tls_protocols = TLSv1, TLSv1.2\ntls_eecdh_auto_curves = X25519 secp256r1\n",
                encoding="utf-8",
            )

            (root / "etc" / "dovecot" / "conf.d").mkdir(parents=True)
            (root / "etc" / "dovecot" / "conf.d" / "10-ssl.conf").write_text(
                "ssl_min_protocol = TLSv1\nssl_curve_list = X25519:secp256r1\n",
                encoding="utf-8",
            )

            res = audit_linux_host(root=root)

        rules = {f.rule_id for f in res.findings}
        self.assertIn("HOST-CRYPTO-POLICY-LEGACY", rules)
        self.assertIn("HOST-OPENSSL-LEGACY-TLS", rules)
        self.assertIn("HOST-OPENSSL-NO-PQC-GROUP", rules)
        self.assertIn("VPN-IPSEC-WEAK-PROPOSAL", rules)
        self.assertIn("VPN-IPSEC-NO-PQC", rules)
        self.assertIn("HOST-POSTFIX-LEGACY-TLS", rules)
        self.assertIn("HOST-POSTFIX-NO-PQC-CURVE", rules)
        self.assertIn("HOST-DOVECOT-LEGACY-TLS", rules)
        self.assertIn("HOST-DOVECOT-NO-PQC-CURVE", rules)

        # Verify hardened variants pass cleanly and IPsec emits valid CycloneDX "ipsec" protocol
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc" / "crypto-policies").mkdir(parents=True)
            (root / "etc" / "crypto-policies" / "config").write_text("FUTURE\n", encoding="utf-8")
            (root / "etc" / "ssl").mkdir(parents=True)
            (root / "etc" / "ssl" / "openssl.cnf").write_text(
                "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:X25519\n",
                encoding="utf-8",
            )
            (root / "etc" / "swanctl").mkdir(parents=True)
            (root / "etc" / "swanctl" / "swanctl.conf").write_text(
                "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\nppk_required = yes\n",
                encoding="utf-8",
            )
            (root / "etc" / "postfix").mkdir(parents=True)
            (root / "etc" / "postfix" / "main.cf").write_text(
                "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\ntls_eecdh_auto_curves = X25519MLKEM768 X25519\n",
                encoding="utf-8",
            )
            (root / "etc" / "dovecot" / "conf.d").mkdir(parents=True)
            (root / "etc" / "dovecot" / "conf.d" / "10-ssl.conf").write_text(
                "ssl_min_protocol = TLSv1.3\nssl_curve_list = X25519MLKEM768:X25519\n",
                encoding="utf-8",
            )
            hardened = audit_linux_host(root=root)

        self.assertTrue(hardened.pqc_ready)
        self.assertEqual(hardened.score, 100)
        self.assertEqual(hardened.findings, [])

        cbom = json.loads(render_cbom(ScanReport(tool_version="0.3.0", results=[hardened])))
        ipsec_comp = next(c for c in cbom["components"] if c["name"] == "IPsec-IKEv2-PQC")
        self.assertEqual(ipsec_comp["cryptoProperties"]["protocolProperties"]["type"], "ipsec")

    def test_ssh_mac_audit_live_and_host(self) -> None:
        ssh_res = evaluate_ssh_kexinit(
            TargetResult(target="srv.internal:22", target_type=TargetType.SSH),
            SSHKexInit(
                banner="SSH-2.0-OpenSSH_10.0p1",
                kex_algorithms=["mlkem768x25519-sha256"],
                host_key_algorithms=["ssh-ed25519"],
                ciphers_c2s=["aes256-gcm@openssh.com"],
                ciphers_s2c=["aes256-gcm@openssh.com"],
                macs_c2s=["hmac-sha1", "hmac-sha2-512-etm@openssh.com"],
            ),
        )
        self.assertIn("SSH-WEAK-MAC", {f.rule_id for f in ssh_res.findings})

        cbom = json.loads(render_cbom(ScanReport(tool_version="0.3.0", results=[ssh_res])))
        mac_comp = next(c for c in cbom["components"] if c["name"] == "hmac-sha2-512-etm@openssh.com")
        ap = mac_comp["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(ap["primitive"], "mac")
        self.assertEqual(ap["parameterSetIdentifier"], "512")
        self.assertEqual(ap["cryptoFunctions"], ["tag"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ssh_dir = root / "etc" / "ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "sshd_config").write_text(
                "KexAlgorithms mlkem768x25519-sha256\nMACs hmac-md5,hmac-sha2-512-etm@openssh.com\n",
                encoding="utf-8",
            )
            host_res = audit_linux_host(root=root)
        self.assertIn("HOST-SSH-WEAK-MAC", {f.rule_id for f in host_res.findings})

    def test_cidr_expansion_and_stdin_targets(self) -> None:
        eps = expand_target("10.0.0.0/30", default_port=22)
        self.assertEqual([e.label for e in eps], ["10.0.0.1:22", "10.0.0.2:22"])

        eps_port = expand_target("10.0.0.0/30:2222", default_port=22)
        self.assertEqual([e.label for e in eps_port], ["10.0.0.1:2222", "10.0.0.2:2222"])

        single = expand_target("10.0.0.5/32", default_port=443)
        self.assertEqual([e.label for e in single], ["10.0.0.5:443"])

        v6 = expand_target("[fd00::/127]:443", default_port=443)
        self.assertEqual(len(v6), 2)

        with self.assertRaises(ValueError):
            expand_target("10.0.0.0/16", default_port=22)

        fake_stdin = io.StringIO("# comment\nexample.com\n\n10.0.0.0/30\n")
        with patch("sys.stdin", fake_stdin):
            collected = _collect_targets(["cli.example.com"], Path("-"))
        self.assertEqual(collected, ["cli.example.com", "example.com", "10.0.0.0/30"])


if __name__ == "__main__":
    unittest.main()
