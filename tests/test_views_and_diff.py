from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from pqprobe.cli import main
from pqprobe.models.crypto import CryptoAsset, Finding, Remediation
from pqprobe.models.enums import AssetKind, QuantumStatus, Severity, TargetType
from pqprobe.models.report import ScanReport, TargetResult
from pqprobe.services.diff import diff_reports
from pqprobe.views.ansi import badge, progress_bar
from pqprobe.views.base import render_diff, render_report
from pqprobe.views.progress import TerminalProgress


def _sample_report(score: int = 70, include_hndl: bool = True) -> ScanReport:
    findings = []
    if include_hndl:
        findings.append(
            Finding(
                rule_id="TLS-NO-PQC-KEX",
                title="Classical-only TLS key exchange (HNDL risk)",
                severity=Severity.HIGH,
                status=QuantumStatus.VULNERABLE_HNDL,
                location="example.com:443",
                description="Negotiated classical x25519 key exchange.",
                algorithm="x25519",
                hndl_risk=True,
                remediation=Remediation(
                    summary="Enable X25519MLKEM768.",
                    snippet="ssl_ecdh_curve X25519MLKEM768:X25519;",
                ),
            )
        )
    res = TargetResult(
        target="example.com:443",
        target_type=TargetType.TLS,
        score=score,
        grade="B" if score >= 70 else "D",
        pqc_ready=not include_hndl,
        assets=[
            CryptoAsset(
                name="x25519" if include_hndl else "X25519MLKEM768",
                kind=AssetKind.KEY_EXCHANGE,
                location="example.com:443",
                status=QuantumStatus.VULNERABLE_HNDL if include_hndl else QuantumStatus.SAFE,
                family="ECDH" if include_hndl else "ML-KEM",
                primitive="key-agree" if include_hndl else "kem",
                nist_level=0 if include_hndl else 3,
                oid=None if include_hndl else "2.16.840.1.101.3.4.4.2",
            )
        ],
        findings=findings,
    )
    return ScanReport(tool_version="0.1.0", results=[res])


class ViewsDiffAndCLITests(unittest.TestCase):
    def test_all_report_renderers(self) -> None:
        report = _sample_report()

        term = render_report(report, fmt="terminal", show_remediation=True, no_color=True)
        self.assertIn("TLS-NO-PQC-KEX", term)
        self.assertIn("X25519MLKEM768", term)
        self.assertIn("[HNDL]", term)

        colored = render_report(report, fmt="terminal", show_remediation=True, force_color=True)
        self.assertIn("\033[", colored)

        self.assertEqual(badge("HIGH", "\033[41m", enabled=False), "[HIGH]")
        self.assertIn("\033[41m", badge("HIGH", "\033[41m", enabled=True))
        self.assertEqual(len(progress_bar(0.5, width=10, color=False, unicode_ok=False)), 12)

        buf = io.StringIO()
        buf.isatty = lambda: True  # type: ignore[method-assign]
        prog = TerminalProgress(enabled=True, color=False, stream=buf)
        prog.update(1, 2, "tls example.com:443")
        prog.finish()
        self.assertIn("50%", buf.getvalue())

        raw_json = json.loads(render_report(report, fmt="json"))
        self.assertEqual(raw_json["overall_score"], 70)

        cbom = json.loads(render_report(report, fmt="cbom"))
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertEqual(cbom["components"][0]["type"], "cryptographic-asset")

        sarif = json.loads(render_report(report, fmt="sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "TLS-NO-PQC-KEX")

        md = render_report(report, fmt="markdown", show_remediation=True)
        self.assertIn("# pqprobe Quantum Readiness Report", md)
        self.assertIn("TLS-NO-PQC-KEX", md)

    def test_diff_detects_resolved_and_introduced(self) -> None:
        before = _sample_report(score=65, include_hndl=True).to_dict()
        after = _sample_report(score=100, include_hndl=False).to_dict()

        summary = diff_reports(before, after)
        self.assertEqual(summary.score_delta, 35)
        self.assertEqual(len(summary.resolved), 1)
        self.assertEqual(len(summary.introduced), 0)

        rendered = render_diff(summary, fmt="terminal", no_color=True)
        self.assertIn("+35", rendered)

    def test_cli_host_and_diff_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rootfs"
            ssh_dir = root / "etc" / "ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "sshd_config").write_text(
                "KexAlgorithms curve25519-sha256\n",
                encoding="utf-8",
            )
            base_out = Path(tmp) / "base.json"
            curr_out = Path(tmp) / "curr.json"

            # Should return exit code 2 when --fail-on high is triggered
            rc = main(["host", "--root", str(root), "-f", "json", "-o", str(base_out), "--fail-on", "high"])
            self.assertEqual(rc, 2)
            self.assertTrue(base_out.is_file())

            # Remediate sshd_config and re-scan
            (ssh_dir / "sshd_config").write_text(
                "KexAlgorithms mlkem768x25519-sha256\n",
                encoding="utf-8",
            )
            rc2 = main(["host", "--root", str(root), "-f", "json", "-o", str(curr_out), "--fail-on", "high"])
            self.assertEqual(rc2, 0)

            # Diff should show 0 regressions -> exit code 0
            rc_diff = main(["diff", str(base_out), str(curr_out), "--fail-on-regression", "--no-color"])
            self.assertEqual(rc_diff, 0)

            # Reversed diff simulates regression -> exit code 2
            rc_reg = main(["diff", str(curr_out), str(base_out), "--fail-on-regression", "--no-color"])
            self.assertEqual(rc_reg, 2)

            # Combined audit command with --host + --format cbom
            cbom_out = Path(tmp) / "combined.cbom.json"
            rc_audit = main(["audit", "--host", "--root", str(root), "-f", "cbom", "-o", str(cbom_out)])
            self.assertEqual(rc_audit, 0)
            cbom_doc = json.loads(cbom_out.read_text(encoding="utf-8"))
            self.assertEqual(cbom_doc["bomFormat"], "CycloneDX")
            self.assertEqual(cbom_doc["specVersion"], "1.6")


if __name__ == "__main__":
    unittest.main()
