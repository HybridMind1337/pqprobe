from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pqprobe import __version__
from pqprobe.controllers.diff_controller import DiffController
from pqprobe.controllers.scan_controller import ScanController
from pqprobe.models.enums import Severity
from pqprobe.services.cbom_merge import merge_cbom_files
from pqprobe.services.discover import DiscoveryResult, discover_linux_targets
from pqprobe.services.remediate import generate_remediation_script
from pqprobe.utils.fs import read_text_bounded
from pqprobe.utils.starttls import STARTTLS_DEFAULT_PORTS
from pqprobe.views.base import SUPPORTED_FORMATS, render_diff, render_report, render_report_bytes
from pqprobe.views.progress import TerminalProgress


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-f",
        "--format",
        choices=SUPPORTED_FORMATS,
        default="terminal",
        help="output format (default: terminal)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="write output to a file (required for -f pdf)",
    )
    parser.add_argument(
        "--remediate",
        action="store_true",
        help="include remediation snippets in terminal/markdown output",
    )
    parser.add_argument(
        "--compliance",
        action="store_true",
        help="include NIST IR 8547 / CNSA 2.0 / NIS2 compliance block in terminal output",
    )
    parser.add_argument(
        "--fix-script",
        type=Path,
        default=None,
        help="write a safe, dry-run-capable Linux hardening bash script to FILE",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="exit with code 2 when any finding meets or exceeds this severity",
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--color", action="store_true", help="force ANSI colors when redirected")
    parser.add_argument("--no-progress", action="store_true", help="disable live progress bar on stderr")


def _add_network_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("targets", nargs="*", help="host, host:port, or CIDR subnet targets")
    parser.add_argument(
        "-i",
        "--file",
        type=Path,
        default=None,
        help="read newline-separated targets from file (use '-' for stdin)",
    )
    parser.add_argument("-t", "--timeout", type=float, default=5.0, help="per-target timeout in seconds (default: 5.0)")
    parser.add_argument("-w", "--workers", type=int, default=8, help="concurrent probe threads (default: 8, max: 32)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqprobe",
        description="Post-quantum cryptographic readiness scanner, CycloneDX CBOM, and PDF report generator.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"pqprobe {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    tls_p = sub.add_parser("tls", help="probe live TLS 1.3 endpoints for PQC key exchange and cert keys")
    _add_network_args(tls_p)
    tls_p.add_argument(
        "--all-groups",
        action="store_true",
        help="enumerate all standardized and draft PQC groups via individual HRR probes",
    )
    tls_p.add_argument(
        "--starttls",
        choices=tuple(STARTTLS_DEFAULT_PORTS.keys()),
        default=None,
        help="negotiate explicit STARTTLS before probing (smtp, imap, pop3, postgres)",
    )
    _add_output_args(tls_p)

    ssh_p = sub.add_parser("ssh", help="probe live SSH-2.0 servers for mlkem768/sntrup761 KEX and ciphers")
    _add_network_args(ssh_p)
    _add_output_args(ssh_p)

    host_p = sub.add_parser("host", help="audit local Linux host configs (SSH, Nginx, Apache, HAProxy, VPN, certs)")
    host_p.add_argument("--root", type=Path, default=Path("/"), help="filesystem root prefix to audit (default: /)")
    host_p.add_argument("--cert-dir", type=Path, action="append", default=[], help="extra X.509 cert directory")
    _add_output_args(host_p)

    audit_p = sub.add_parser("audit", help="run a combined host + TLS + SSH audit into one report/CBOM/PDF")
    audit_p.add_argument("--host", action="store_true", help="include local Linux host audit")
    audit_p.add_argument("--root", type=Path, default=Path("/"), help="filesystem root prefix for --host")
    audit_p.add_argument("--cert-dir", type=Path, action="append", default=[], help="extra cert dir for --host")
    audit_p.add_argument("--tls", nargs="+", default=[], metavar="TARGET", help="TLS host[:port] targets")
    audit_p.add_argument("--ssh", nargs="+", default=[], metavar="TARGET", help="SSH host[:port] targets")
    audit_p.add_argument("--all-groups", action="store_true", help="enumerate all TLS PQC groups per target")
    audit_p.add_argument(
        "--starttls",
        choices=tuple(STARTTLS_DEFAULT_PORTS.keys()),
        default=None,
        help="negotiate explicit STARTTLS for --tls targets (smtp, imap, pop3, postgres)",
    )
    audit_p.add_argument("-t", "--timeout", type=float, default=5.0, help="per-target timeout (default: 5.0)")
    audit_p.add_argument("-w", "--workers", type=int, default=8, help="concurrent probe threads (default: 8)")
    _add_output_args(audit_p)

    disc_p = sub.add_parser("discover", help="auto-discover Linux TLS/SSH endpoints via /proc/net/tcp and configs")
    disc_p.add_argument("--root", type=Path, default=Path("/"), help="filesystem root prefix (default: /)")
    disc_p.add_argument("--scan", action="store_true", help="immediately audit all discovered targets + host")
    disc_p.add_argument("--all-groups", action="store_true", help="enumerate all TLS PQC groups when --scan is set")
    disc_p.add_argument("-t", "--timeout", type=float, default=5.0, help="per-target timeout (default: 5.0)")
    disc_p.add_argument("-w", "--workers", type=int, default=8, help="concurrent probe threads (default: 8)")
    _add_output_args(disc_p)

    diff_p = sub.add_parser("diff", help="compare two pqprobe JSON reports to track PQC migration")
    diff_p.add_argument("baseline", type=Path, help="baseline pqprobe JSON report")
    diff_p.add_argument("current", type=Path, help="current pqprobe JSON report")
    diff_p.add_argument("-f", "--format", choices=("terminal", "json"), default="terminal", help="output format")
    diff_p.add_argument("--fail-on-regression", action="store_true", help="exit 2 if new findings were introduced")
    diff_p.add_argument("--no-color", action="store_true", help="disable ANSI colors")

    merge_p = sub.add_parser("merge", help="merge multiple CycloneDX 1.6 CBOM JSON files into one deduplicated CBOM")
    merge_p.add_argument("files", nargs="+", type=Path, help="CycloneDX CBOM JSON files to merge")
    merge_p.add_argument("-o", "--output", type=Path, default=None, help="write merged CBOM to FILE (default: stdout)")

    return parser


def _collect_targets(cli_targets: list[str], target_file: Path | None) -> list[str]:
    items = list(cli_targets)
    if target_file is not None:
        if str(target_file) == "-":
            text: str | None = sys.stdin.read()
        else:
            text = read_text_bounded(target_file)
            if text is None:
                raise FileNotFoundError(f"unable to read target list: {target_file}")
        for line in text.splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                items.append(s)
    return items


def _render_discovery(disc: DiscoveryResult, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(disc.to_dict(), indent=2)
    lines = [
        "",
        f"  pqprobe discover  sources={', '.join(disc.sources) or 'none'}",
        f"  TLS targets ({len(disc.tls_targets)}): {', '.join(disc.tls_targets) or '-'}",
        f"  SSH targets ({len(disc.ssh_targets)}): {', '.join(disc.ssh_targets) or '-'}",
        f"  Listening sockets: {len(disc.listening_ports)}",
        "",
    ]
    return "\n".join(lines)


def _emit_report(args: argparse.Namespace, report) -> None:
    if args.format == "pdf":
        if args.output is None:
            raise ValueError("PDF output requires -o/--output FILE (e.g. -o report.pdf)")
        pdf_bytes = render_report_bytes(report, fmt="pdf")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(pdf_bytes)
        print(f"Wrote PDF report ({len(pdf_bytes)} bytes) to {args.output}")
    else:
        rendered = render_report(
            report,
            fmt=args.format,
            show_remediation=args.remediate,
            show_compliance=args.compliance,
            no_color=args.no_color,
            force_color=args.color,
        )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
            print(f"Wrote {args.format} report to {args.output}")
        else:
            print(rendered)

    if args.fix_script is not None:
        script = generate_remediation_script(report)
        args.fix_script.parent.mkdir(parents=True, exist_ok=True)
        args.fix_script.write_text(script, encoding="utf-8")
        print(f"Wrote hardening script to {args.fix_script} (review with --dry-run first)")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "diff":
            summary = DiffController().compare_files(args.baseline, args.current)
            print(render_diff(summary, fmt=args.format, no_color=args.no_color))
            return 2 if (args.fail_on_regression and summary.introduced) else 0

        if args.command == "merge":
            merged = merge_cbom_files(args.files, tool_version=__version__)
            rendered = json.dumps(merged, indent=2)
            if args.output is not None:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered + "\n", encoding="utf-8")
                print(
                    f"Merged {len(args.files)} CBOM(s) -> {len(merged['components'])} components written to {args.output}"
                )
            else:
                print(rendered)
            return 0

        if args.command == "discover" and not args.scan:
            disc = discover_linux_targets(root=args.root)
            out_text = _render_discovery(disc, fmt="json" if args.format == "json" else "terminal")
            if args.output is not None:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(out_text + "\n", encoding="utf-8")
            else:
                print(out_text)
            return 0

        progress = TerminalProgress(enabled=not args.no_progress, color=not args.no_color)
        try:
            if args.command in ("tls", "ssh"):
                targets = _collect_targets(args.targets, args.file)
                if not targets:
                    parser.error(f"'{args.command}' requires at least one target or --file")
                controller = ScanController(timeout=args.timeout, workers=args.workers, on_progress=progress.update)
                report = (
                    controller.scan_tls(targets, all_groups=args.all_groups, starttls=args.starttls)
                    if args.command == "tls"
                    else controller.scan_ssh(targets)
                )
            elif args.command == "host":
                controller = ScanController(on_progress=progress.update)
                report = controller.scan_host(root=args.root, extra_cert_dirs=args.cert_dir)
            elif args.command == "audit":
                if not (args.host or args.tls or args.ssh):
                    parser.error("'audit' requires at least one of --host, --tls, or --ssh")
                controller = ScanController(timeout=args.timeout, workers=args.workers, on_progress=progress.update)
                report = controller.scan_combined(
                    tls_targets=args.tls,
                    ssh_targets=args.ssh,
                    include_host=args.host,
                    root=args.root,
                    extra_cert_dirs=args.cert_dir,
                    all_groups=args.all_groups,
                    starttls=args.starttls,
                )
            elif args.command == "discover":
                disc = discover_linux_targets(root=args.root)
                controller = ScanController(timeout=args.timeout, workers=args.workers, on_progress=progress.update)
                report = controller.scan_combined(
                    tls_targets=disc.tls_targets,
                    ssh_targets=disc.ssh_targets,
                    include_host=True,
                    root=args.root,
                    all_groups=args.all_groups,
                )
            else:
                parser.error(f"unknown command: {args.command}")
                return 2
        finally:
            progress.finish()

        _emit_report(args, report)

        fail_sev = Severity(args.fail_on) if args.fail_on else None
        return 2 if ScanController.should_fail(report, fail_sev) else 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"pqprobe: error: {exc}", file=sys.stderr)
        return 1
