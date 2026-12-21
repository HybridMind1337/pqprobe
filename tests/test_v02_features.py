from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pqprobe.cli import main
from pqprobe.services.compliance import evaluate_compliance
from pqprobe.services.discover import discover_linux_targets, parse_proc_net_tcp
from pqprobe.services.remediate import generate_remediation_script
from pqprobe.views.pdf_view import render_pdf
from test_views_and_diff import _sample_report


class V02FeaturesTests(unittest.TestCase):
    def test_compliance_evaluation(self) -> None:
        vuln_checks = evaluate_compliance(_sample_report(score=65, include_hndl=True))
        by_fw = {(c.framework, c.control): c.status for c in vuln_checks}
        self.assertEqual(by_fw[("NIST IR 8547", "Key Establishment (FIPS 203)")], "FAIL")
        self.assertEqual(by_fw[("NSA CNSA 2.0", "AES-256 + ML-KEM Suite")], "FAIL")

        safe_checks = evaluate_compliance(_sample_report(score=100, include_hndl=False))
        self.assertTrue(all(c.status == "PASS" for c in safe_checks))

    def test_proc_net_tcp_parser_and_linux_discovery(self) -> None:
        sample_tcp = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            "   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
            "   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
            "   2: 0100007F:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000     0\n"
        )
        listeners = parse_proc_net_tcp(sample_tcp, ipv6=False)
        self.assertEqual(listeners, [("0.0.0.0", 443), ("127.0.0.1", 22)])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "proc" / "net").mkdir(parents=True)
            (root / "proc" / "net" / "tcp").write_text(sample_tcp, encoding="utf-8")
            (root / "etc" / "nginx" / "conf.d").mkdir(parents=True)
            (root / "etc" / "nginx" / "conf.d" / "app.conf").write_text(
                "server {\n  listen 443 ssl;\n  server_name api.example.org _;\n}\n",
                encoding="utf-8",
            )
            (root / "etc" / "ssh").mkdir(parents=True)
            (root / "etc" / "ssh" / "ssh_config").write_text(
                "Host bastion\n  HostName bastion.example.org\n",
                encoding="utf-8",
            )

            disc = discover_linux_targets(root=root)

        self.assertIn("127.0.0.1:443", disc.tls_targets)
        self.assertIn("api.example.org:443", disc.tls_targets)
        self.assertIn("127.0.0.1:22", disc.ssh_targets)
        self.assertIn("bastion.example.org", disc.ssh_targets)

    def test_remediation_script_generation(self) -> None:
        script = generate_remediation_script(_sample_report(score=65, include_hndl=True))
        self.assertIn("#!/usr/bin/env bash", script)
        self.assertIn("X25519MLKEM768", script)
        self.assertIn("nginx -t", script)
        self.assertIn("--dry-run", script)

    def test_pure_python_pdf_generation_and_cli_export(self) -> None:
        pdf_bytes = render_pdf(_sample_report(score=65, include_hndl=True))
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4\n"))
        self.assertTrue(pdf_bytes.endswith(b"%%EOF\n"))
        self.assertIn(b"/Type /Catalog", pdf_bytes)
        self.assertIn(b"/FlateDecode", pdf_bytes)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rootfs"
            (root / "etc" / "ssh").mkdir(parents=True)
            (root / "etc" / "ssh" / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n", encoding="utf-8")
            pdf_out = Path(tmp) / "audit.pdf"
            fix_out = Path(tmp) / "harden.sh"

            rc = main(
                [
                    "host",
                    "--root",
                    str(root),
                    "-f",
                    "pdf",
                    "-o",
                    str(pdf_out),
                    "--fix-script",
                    str(fix_out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(pdf_out.is_file())
            self.assertTrue(pdf_out.read_bytes().startswith(b"%PDF-1.4"))
            self.assertTrue(fix_out.is_file())
            self.assertIn("sshd -t", fix_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
