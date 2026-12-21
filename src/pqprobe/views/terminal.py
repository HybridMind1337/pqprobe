from __future__ import annotations

import re

from pqprobe.models.enums import Severity, TargetType
from pqprobe.models.report import DiffSummary, ScanReport, TargetResult
from pqprobe.services.compliance import evaluate_compliance
from pqprobe.views.ansi import (
    BG_CYAN,
    BG_DARK_RED,
    BG_GRAY,
    BG_GREEN,
    BG_MAGENTA,
    BG_RED,
    BG_YELLOW,
    BOLD,
    BOLD_GREEN,
    BOLD_RED,
    BOLD_WHITE,
    DIM,
    FG_CYAN,
    FG_GRAY,
    FG_GREEN,
    FG_RED,
    FG_YELLOW,
    badge,
    enable_windows_vt,
    paint,
    progress_bar,
    score_color,
    supports_unicode,
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_SEV_LABEL: dict[Severity, str] = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}

_SEV_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: BG_DARK_RED,
    Severity.HIGH: BG_RED,
    Severity.MEDIUM: BG_YELLOW,
    Severity.LOW: BG_CYAN,
    Severity.INFO: BG_GRAY,
}


def _vis_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _pad(text: str, width: int) -> str:
    extra = width - _vis_len(text)
    return text + (" " * extra if extra > 0 else "")


def _short_cipher(name: str) -> str:
    mapping = {
        "TLS_AES_256_GCM_SHA384": "AES-256-GCM",
        "TLS_AES_128_GCM_SHA256": "AES-128-GCM",
        "TLS_CHACHA20_POLY1305_SHA256": "ChaCha20-Poly1305",
    }
    return mapping.get(name, name)


def _short_cert(name: str) -> str:
    return name.replace("ECDSA-secp256r1", "ECDSA P-256").replace("ECDSA-secp384r1", "ECDSA P-384")


def _target_kex_cell(res: TargetResult, color: bool) -> str:
    if res.error:
        return paint("probe error", FG_RED, color)
    if res.target_type == TargetType.TLS:
        kex = str(res.metadata.get("key_exchange", "-"))
        kex_color = FG_GREEN if ("MLKEM" in kex or "ML-KEM" in kex) else FG_RED
        return paint(kex, kex_color, color)
    if res.target_type == TargetType.SSH:
        kex = str(res.metadata.get("preferred_kex", "-"))
        has_pqc = bool(res.metadata.get("pqc_kex"))
        return paint(kex, FG_GREEN if has_pqc else FG_RED, color)
    # HOST
    pqc_ssh = bool(res.metadata.get("ssh_pqc_kex_configured"))
    return paint("host PQC ok" if res.pqc_ready else ("ssh PQC" if pqc_ssh else "classical"), FG_GREEN if res.pqc_ready else FG_YELLOW, color)


def _target_detail_cell(res: TargetResult, dot: str) -> str:
    if res.error:
        return res.error[:44]
    parts: list[str] = []
    if res.target_type == TargetType.TLS:
        cipher = res.metadata.get("cipher_suite")
        cert = res.metadata.get("cert_key")
        exp = res.metadata.get("cert_expires")
        groups = res.metadata.get("supported_pqc_groups")
        if cipher:
            parts.append(_short_cipher(str(cipher)))
        if cert:
            parts.append(_short_cert(str(cert)))
        if exp:
            parts.append(f"exp {exp}")
        if groups:
            parts.append(f"{len(groups)} PQC grp")
    elif res.target_type == TargetType.SSH:
        pqc_list = res.metadata.get("pqc_kex") or []
        if pqc_list:
            parts.append(f"{len(pqc_list)} PQC KEX")
        banner = res.metadata.get("banner")
        if banner:
            parts.append(str(banner).replace("SSH-2.0-", ""))
    else:
        for key, label in (
            ("ssh_configs_scanned", "ssh"),
            ("nginx_configs_scanned", "nginx"),
            ("certificates_scanned", "certs"),
            ("wireguard_peers", "wg"),
        ):
            val = res.metadata.get(key)
            if val:
                parts.append(f"{val} {label}")
    return f" {dot} ".join(parts) if parts else "-"


def _render_overview_table(report: ScanReport, color: bool, unicode_ok: bool) -> list[str]:
    dot = "·" if unicode_ok else "|"
    hr = "─" if unicode_ok else "-"

    rows: list[tuple[str, str, str, str, str, str]] = []
    for res in report.results:
        t_name = paint(res.target, BOLD_WHITE, color)
        t_type = paint(res.target_type.value.upper(), FG_CYAN, color)
        if res.error:
            status = badge("ERROR", BG_RED, color)
        elif res.pqc_ready:
            status = badge("PQC-READY", BG_GREEN, color)
        else:
            status = badge("NOT-READY", BG_RED, color)
        score = paint(f"{res.score:3d} ({res.grade})", score_color(res.score), color)
        kex = _target_kex_cell(res, color)
        details = paint(_target_detail_cell(res, dot), DIM, color)
        rows.append((t_name, t_type, status, score, kex, details))

    headers = ("TARGET", "TYPE", "STATUS", "SCORE", "KEY EXCHANGE", "DETAILS")
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], _vis_len(cell))

    def fmt_row(cells: tuple[str, ...]) -> str:
        return "  " + "   ".join(_pad(c, col_widths[i]) for i, c in enumerate(cells)).rstrip()

    total_w = sum(col_widths) + 3 * (len(headers) - 1)
    header_line = fmt_row(tuple(paint(h, FG_GRAY, color) for h in headers))
    sep_line = "  " + paint(hr * min(total_w, 100), FG_GRAY, color)

    lines = [header_line, sep_line]
    for row in rows:
        lines.append(fmt_row(row))
    return lines


def _render_findings(
    report: ScanReport,
    show_remediation: bool,
    color: bool,
    unicode_ok: bool,
) -> list[str]:
    targets_with_issues = [r for r in report.results if r.findings or r.error]
    if not targets_with_issues:
        ok = "✓" if unicode_ok else "+"
        return [f"  {paint(f'{ok} All scanned targets passed with zero findings.', FG_GREEN, color)}"]

    lines: list[str] = [f"  {paint('FINDINGS', BOLD, color)}"]

    for res in targets_with_issues:
        lines.append("")
        lines.append(f"  {paint(res.target, BOLD_WHITE, color)}")

        if res.error:
            lines.append(f"    {badge('ERR ', BG_RED, color)}  {paint(res.error, FG_RED, color)}")
            continue

        rule_w = max((len(f.rule_id) for f in res.findings), default=16)

        for idx, finding in enumerate(res.findings):
            sev = _pad(badge(_SEV_LABEL[finding.severity], _SEV_STYLE[finding.severity], color), 6)
            rule = paint(finding.rule_id.ljust(rule_w), FG_CYAN, color)
            hndl = f"  {badge('HNDL', BG_MAGENTA, color)}" if finding.hndl_risk else ""
            alg = paint(f" ({finding.algorithm})", DIM, color) if finding.algorithm else ""

            lines.append(f"    {sev}  {rule}  {finding.title}{alg}{hndl}")

            indent = " " * 12
            if finding.location and finding.location != res.target:
                lines.append(f"{indent}{paint('Location:', FG_GRAY, color)} {finding.location}")

            if show_remediation and finding.remediation:
                lines.append(f"{indent}{paint('Fix:', FG_GREEN, color)} {finding.remediation.summary}")
                if finding.remediation.snippet:
                    for snip in finding.remediation.snippet.splitlines():
                        lines.append(f"{indent}     {paint(snip, FG_CYAN, color)}")
                if idx < len(res.findings) - 1:
                    lines.append("")

    return lines


def _render_compliance(report: ScanReport, color: bool) -> list[str]:
    checks = evaluate_compliance(report)
    style_map = {"PASS": BG_GREEN, "WARN": BG_YELLOW, "FAIL": BG_RED}
    lines = [f"  {paint('COMPLIANCE', BOLD, color)}", ""]
    fw_w = max(len(c.framework) for c in checks)
    for chk in checks:
        pill = _pad(badge(chk.status, style_map.get(chk.status, BG_GRAY), color), 6)
        fw = paint(chk.framework.ljust(fw_w), BOLD_WHITE, color)
        dl = paint(f"({chk.deadline})", DIM, color)
        lines.append(f"    {pill}  {fw}  {chk.control}  {dl}")
        lines.append(f"            {paint(chk.summary, DIM, color)}")
    return lines


def render_terminal(
    report: ScanReport,
    show_remediation: bool = False,
    show_compliance: bool = False,
    color: bool = False,
) -> str:
    if color:
        enable_windows_vt()
    unicode_ok = supports_unicode()
    hr = "─" if unicode_ok else "-"
    dot = "·" if unicode_ok else "|"

    overall = report.overall_score
    ready_cnt = sum(1 for r in report.results if r.pqc_ready)
    total_cnt = len(report.results)
    bar = progress_bar(overall / 100.0, width=18, color=color, unicode_ok=unicode_ok)
    ready_col = BOLD_GREEN if (ready_cnt == total_cnt and total_cnt > 0) else FG_YELLOW

    lines: list[str] = [
        "",
        f"  {paint(f'pqprobe v{report.tool_version}', BOLD_WHITE, color)}   {paint('Post-Quantum Readiness Report', DIM, color)}",
        (
            f"  {paint('Overall', FG_GRAY, color)}  {bar}  "
            f"{paint(f'{overall}/100', score_color(overall), color)}   "
            f"{paint(f'({ready_cnt}/{total_cnt} PQC-ready)', ready_col, color)}"
        ),
        "",
    ]

    if report.results:
        lines.extend(_render_overview_table(report, color=color, unicode_ok=unicode_ok))
        lines.append("")
        if show_compliance:
            lines.extend(_render_compliance(report, color=color))
            lines.append("")
        lines.extend(_render_findings(report, show_remediation=show_remediation, color=color, unicode_ok=unicode_ok))
        lines.append("")

    counts = report.severity_counts()
    summary_items = [
        paint(f"{counts['critical']} Critical", BOLD_RED if counts["critical"] else FG_GRAY, color),
        paint(f"{counts['high']} High", FG_RED if counts["high"] else FG_GRAY, color),
        paint(f"{counts['medium']} Medium", FG_YELLOW if counts["medium"] else FG_GRAY, color),
        paint(f"{counts['low']} Low", FG_CYAN if counts["low"] else FG_GRAY, color),
    ]
    lines.append("  " + paint(hr * 76, FG_GRAY, color))
    lines.append(f"  {paint('Summary', FG_GRAY, color)}   " + f" {paint(dot, FG_GRAY, color)} ".join(summary_items))
    lines.append("")
    return "\n".join(lines)


def render_diff_terminal(summary: DiffSummary, color: bool = False) -> str:
    if color:
        enable_windows_vt()
    unicode_ok = supports_unicode()
    ok = "✓" if unicode_ok else "+"
    fail = "✗" if unicode_ok else "x"

    delta_sign = "+" if summary.score_delta > 0 else ""
    delta_badge = badge(
        f"{delta_sign}{summary.score_delta}",
        BG_GREEN if summary.score_delta >= 0 else BG_RED,
        color,
    )
    bar = progress_bar(summary.current_score / 100.0, width=16, color=color, unicode_ok=unicode_ok)

    lines = [
        "",
        f"  {paint('pqprobe diff', BOLD, color)}   {summary.baseline_score} -> {summary.current_score}  {delta_badge}  {bar}",
        (
            f"  {paint('resolved:', FG_GREEN, color)} {len(summary.resolved)}   "
            f"{paint('introduced:', FG_RED, color)} {len(summary.introduced)}   "
            f"{paint('unchanged:', FG_GRAY, color)} {summary.unchanged_count}"
        ),
    ]

    if summary.resolved:
        lines.append("")
        lines.append(f"  {paint('Resolved findings', BOLD_GREEN, color)}")
        for item in summary.resolved:
            lines.append(f"    {paint(ok, FG_GREEN, color)}  [{item.severity.upper()}] {item.rule_id}  {item.title} ({item.location})")

    if summary.introduced:
        lines.append("")
        lines.append(f"  {paint('Introduced findings', BOLD_RED, color)}")
        for item in summary.introduced:
            lines.append(f"    {paint(fail, FG_RED, color)}  [{item.severity.upper()}] {item.rule_id}  {item.title} ({item.location})")

    lines.append("")
    return "\n".join(lines)
