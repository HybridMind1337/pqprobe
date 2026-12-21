from __future__ import annotations

import textwrap

from pqprobe.models.enums import Severity, TargetType
from pqprobe.models.report import ScanReport, TargetResult
from pqprobe.services.compliance import evaluate_compliance
from pqprobe.utils.pdf_writer import CONTENT_W, MARGIN_X, PAGE_W, PDFDocument, RGB

# Clean slate/security report palette
NAVY: RGB = (0.06, 0.09, 0.16)
SLATE_TEXT: RGB = (0.12, 0.16, 0.23)
MUTED: RGB = (0.42, 0.48, 0.56)
BORDER: RGB = (0.86, 0.89, 0.93)
ROW_ALT: RGB = (0.96, 0.97, 0.99)
CODE_BG: RGB = (0.94, 0.96, 0.98)
WHITE: RGB = (1.0, 1.0, 1.0)

GREEN: RGB = (0.09, 0.56, 0.29)
AMBER: RGB = (0.80, 0.49, 0.04)
RED: RGB = (0.78, 0.14, 0.18)
DARK_RED: RGB = (0.58, 0.08, 0.12)
PURPLE: RGB = (0.48, 0.23, 0.78)
CYAN: RGB = (0.06, 0.45, 0.64)

_SEV_RGB: dict[Severity, RGB] = {
    Severity.CRITICAL: DARK_RED,
    Severity.HIGH: RED,
    Severity.MEDIUM: AMBER,
    Severity.LOW: CYAN,
    Severity.INFO: MUTED,
}

_COMP_RGB: dict[str, RGB] = {
    "PASS": GREEN,
    "WARN": AMBER,
    "FAIL": RED,
}


def _score_rgb(score: int) -> RGB:
    if score >= 85:
        return GREEN
    if score >= 70:
        return AMBER
    return RED


def _short_detail(res: TargetResult) -> str:
    if res.error:
        return res.error[:40]
    if res.target_type == TargetType.TLS:
        cipher = str(res.metadata.get("cipher_suite", ""))
        cipher = cipher.replace("TLS_AES_256_GCM_SHA384", "AES-256-GCM").replace(
            "TLS_AES_128_GCM_SHA256", "AES-128-GCM"
        )
        cert = str(res.metadata.get("cert_key", "")).replace("ECDSA-secp256r1", "ECDSA P-256")
        return f"{cipher} | {cert}" if cert else cipher
    if res.target_type == TargetType.SSH:
        pqc = res.metadata.get("pqc_kex") or []
        return f"{len(pqc)} PQC KEX" if pqc else "Classical SSH KEX"
    return f"{len(res.assets)} assets audited"


def _kex_label(res: TargetResult) -> str:
    if res.error:
        return "error"
    if res.target_type == TargetType.TLS:
        return str(res.metadata.get("key_exchange", "-"))
    if res.target_type == TargetType.SSH:
        return str(res.metadata.get("preferred_kex", "-"))
    return "Host Audit"


def _draw_header(pdf: PDFDocument, report: ScanReport) -> None:
    banner_h = 84.0
    pdf.fill_rect(0, 0, PAGE_W, banner_h, NAVY)
    pdf.text(MARGIN_X, 34, "pqprobe", font="F2", size=20.0, rgb=WHITE)
    pdf.text(MARGIN_X + 88, 34, f"v{report.tool_version}", font="F1", size=10.0, rgb=(0.64, 0.72, 0.84))
    pdf.text(
        MARGIN_X,
        54,
        "Post-Quantum Cryptographic Readiness & Risk Assessment",
        font="F1",
        size=10.5,
        rgb=(0.82, 0.87, 0.94),
    )
    pdf.text(
        MARGIN_X,
        70,
        f"Generated: {report.generated_at[:19].replace('T', ' ')} UTC",
        font="F1",
        size=8.2,
        rgb=(0.56, 0.64, 0.76),
    )

    # Overall score progress block on right side of banner
    overall = report.overall_score
    box_x = PAGE_W - MARGIN_X - 150.0
    pdf.text(box_x, 30, "OVERALL SCORE", font="F2", size=7.5, rgb=(0.64, 0.72, 0.84))
    pdf.text(box_x + 86, 32, f"{overall}/100", font="F2", size=14.0, rgb=WHITE)
    pdf.fill_rect(box_x, 42, 146.0, 9.0, (0.20, 0.26, 0.36))
    pdf.fill_rect(box_x, 42, max(2.0, 146.0 * (overall / 100.0)), 9.0, _score_rgb(overall))
    ready_cnt = sum(1 for r in report.results if r.pqc_ready)
    pdf.text(
        box_x,
        66,
        f"{ready_cnt} of {len(report.results)} target(s) PQC-ready",
        font="F1",
        size=8.2,
        rgb=(0.76, 0.82, 0.90),
    )
    pdf.y = banner_h + 18.0


def _draw_kpi_cards(pdf: PDFDocument, report: ScanReport) -> None:
    counts = report.severity_counts()
    hndl_count = sum(1 for r in report.results for f in r.findings if f.hndl_risk)
    ready_cnt = sum(1 for r in report.results if r.pqc_ready)
    cards = [
        ("TARGETS SCANNED", str(len(report.results)), SLATE_TEXT),
        ("PQC-READY", f"{ready_cnt}/{len(report.results)}", GREEN if ready_cnt == len(report.results) else AMBER),
        ("HNDL RISKS", str(hndl_count), RED if hndl_count else GREEN),
        ("CRIT / HIGH", f"{counts['critical']} / {counts['high']}", RED if (counts["critical"] + counts["high"]) else GREEN),
    ]
    gap = 10.0
    card_w = (CONTENT_W - gap * 3) / 4.0
    card_h = 46.0
    y0 = pdf.y
    for i, (label, value, col) in enumerate(cards):
        cx = MARGIN_X + i * (card_w + gap)
        pdf.fill_rect(cx, y0, card_w, card_h, ROW_ALT)
        pdf.stroke_rect(cx, y0, card_w, card_h, BORDER)
        pdf.text(cx + 10, y0 + 16, label, font="F2", size=7.2, rgb=MUTED)
        pdf.text(cx + 10, y0 + 36, value, font="F2", size=16.0, rgb=col)
    pdf.y = y0 + card_h + 18.0


def _draw_section_heading(pdf: PDFDocument, title: str) -> None:
    pdf.ensure_space(36.0)
    pdf.text(MARGIN_X, pdf.y + 11, title, font="F2", size=11.5, rgb=NAVY)
    pdf.line(MARGIN_X, pdf.y + 16, MARGIN_X + CONTENT_W, pdf.y + 16, BORDER, line_width=0.8)
    pdf.y += 24.0


def _draw_overview_table(pdf: PDFDocument, report: ScanReport) -> None:
    _draw_section_heading(pdf, "Target Overview")
    cols = (0.0, 132.0, 166.0, 232.0, 278.0, 384.0)
    headers = ("Target", "Type", "Status", "Score", "Key Exchange", "Cipher / Summary")

    pdf.fill_rect(MARGIN_X, pdf.y, CONTENT_W, 18.0, (0.91, 0.93, 0.96))
    for cx, title in zip(cols, headers):
        pdf.text(MARGIN_X + cx + 4, pdf.y + 12.5, title, font="F2", size=8.0, rgb=SLATE_TEXT)
    pdf.y += 18.0

    for idx, res in enumerate(report.results):
        pdf.ensure_space(22.0)
        row_h = 20.0
        if idx % 2 == 1:
            pdf.fill_rect(MARGIN_X, pdf.y, CONTENT_W, row_h, ROW_ALT)
        pdf.line(MARGIN_X, pdf.y + row_h, MARGIN_X + CONTENT_W, pdf.y + row_h, BORDER, line_width=0.4)

        pdf.text(MARGIN_X + cols[0] + 4, pdf.y + 13, res.target[:24], font="F2", size=8.0, rgb=SLATE_TEXT)
        pdf.text(MARGIN_X + cols[1] + 4, pdf.y + 13, res.target_type.value.upper(), font="F1", size=7.8, rgb=CYAN)

        if res.error:
            pdf.badge(MARGIN_X + cols[2] + 2, pdf.y + 4, "ERROR", RED, size=6.8)
        elif res.pqc_ready:
            pdf.badge(MARGIN_X + cols[2] + 2, pdf.y + 4, "PQC-READY", GREEN, size=6.8)
        else:
            pdf.badge(MARGIN_X + cols[2] + 2, pdf.y + 4, "NOT-READY", RED, size=6.8)

        pdf.text(
            MARGIN_X + cols[3] + 4,
            pdf.y + 13,
            f"{res.score} ({res.grade})",
            font="F2",
            size=8.0,
            rgb=_score_rgb(res.score),
        )
        pdf.text(MARGIN_X + cols[4] + 4, pdf.y + 13, _kex_label(res)[:21], font="F1", size=7.6, rgb=SLATE_TEXT)
        pdf.text(MARGIN_X + cols[5] + 4, pdf.y + 13, _short_detail(res)[:28], font="F1", size=7.5, rgb=MUTED)
        pdf.y += row_h

    pdf.y += 14.0


def _draw_compliance_table(pdf: PDFDocument, report: ScanReport) -> None:
    checks = evaluate_compliance(report)
    _draw_section_heading(pdf, "Compliance & Transition Deadlines")

    cols = (0.0, 95.0, 235.0, 285.0)
    headers = ("Framework", "Control", "Status", "Deadline & Assessment")
    pdf.fill_rect(MARGIN_X, pdf.y, CONTENT_W, 18.0, (0.91, 0.93, 0.96))
    for cx, title in zip(cols, headers):
        pdf.text(MARGIN_X + cx + 4, pdf.y + 12.5, title, font="F2", size=8.0, rgb=SLATE_TEXT)
    pdf.y += 18.0

    for idx, chk in enumerate(checks):
        summary_lines = textwrap.wrap(f"[{chk.deadline}] {chk.summary}", width=46) or [""]
        row_h = max(22.0, 10.0 + len(summary_lines) * 10.5)
        pdf.ensure_space(row_h)
        if idx % 2 == 1:
            pdf.fill_rect(MARGIN_X, pdf.y, CONTENT_W, row_h, ROW_ALT)
        pdf.line(MARGIN_X, pdf.y + row_h, MARGIN_X + CONTENT_W, pdf.y + row_h, BORDER, line_width=0.4)

        pdf.text(MARGIN_X + cols[0] + 4, pdf.y + 13, chk.framework, font="F2", size=8.0, rgb=SLATE_TEXT)
        pdf.text(MARGIN_X + cols[1] + 4, pdf.y + 13, chk.control[:32], font="F1", size=7.8, rgb=SLATE_TEXT)
        pdf.badge(MARGIN_X + cols[2] + 2, pdf.y + 4, chk.status, _COMP_RGB.get(chk.status, MUTED), size=6.8, min_width=36.0)

        ty = pdf.y + 12.0
        for sline in summary_lines:
            pdf.text(MARGIN_X + cols[3] + 4, ty, sline, font="F1", size=7.6, rgb=MUTED)
            ty += 10.5
        pdf.y += row_h

    pdf.y += 14.0


def _draw_findings(pdf: PDFDocument, report: ScanReport) -> None:
    _draw_section_heading(pdf, "Detailed Findings & Remediation")
    targets = [r for r in report.results if r.findings or r.error]
    if not targets:
        pdf.text(MARGIN_X, pdf.y + 10, "All scanned targets passed with zero findings.", font="F2", size=9.2, rgb=GREEN)
        pdf.y += 20.0
        return

    for res in targets:
        pdf.ensure_space(34.0)
        pdf.text(MARGIN_X, pdf.y + 11, f"{res.target} ({res.target_type.value.upper()})", font="F2", size=9.8, rgb=NAVY)
        if res.metadata.get("supported_pqc_groups"):
            groups_str = ", ".join(res.metadata["supported_pqc_groups"])
            pdf.text(MARGIN_X + 200, pdf.y + 11, f"PQC Groups: {groups_str}", font="F1", size=8.0, rgb=GREEN)
        pdf.y += 18.0

        if res.error:
            pdf.text(MARGIN_X + 8, pdf.y + 10, f"Error: {res.error}", font="F1", size=8.6, rgb=RED)
            pdf.y += 18.0
            continue

        for finding in res.findings:
            pdf.ensure_space(48.0)
            sev_w = pdf.badge(
                MARGIN_X + 4,
                pdf.y,
                finding.severity.value.upper(),
                _SEV_RGB[finding.severity],
                size=6.8,
                min_width=44.0,
            )
            cur_x = MARGIN_X + 10.0 + sev_w
            if finding.hndl_risk:
                hw = pdf.badge(cur_x, pdf.y, "HNDL", PURPLE, size=6.8)
                cur_x += hw + 6.0

            pdf.text(cur_x, pdf.y + 9.0, f"{finding.rule_id}  -  {finding.title}", font="F2", size=8.6, rgb=SLATE_TEXT)
            pdf.y += 16.0

            if finding.location and finding.location != res.target:
                pdf.text(MARGIN_X + 12, pdf.y + 8, f"Location: {finding.location}", font="F1", size=7.8, rgb=MUTED)
                pdf.y += 11.0

            pdf.wrapped_text(MARGIN_X + 12, finding.description, max_chars=96, font="F1", size=8.2, line_height=11.0, rgb=MUTED)

            if finding.remediation:
                pdf.wrapped_text(
                    MARGIN_X + 12,
                    f"Remediation: {finding.remediation.summary}",
                    max_chars=96,
                    font="F2",
                    size=8.0,
                    line_height=11.0,
                    rgb=GREEN,
                )
                if finding.remediation.snippet:
                    snip_lines = finding.remediation.snippet.splitlines()
                    box_h = 8.0 + len(snip_lines) * 10.5
                    pdf.ensure_space(box_h + 4.0)
                    pdf.fill_rect(MARGIN_X + 12, pdf.y, CONTENT_W - 16, box_h, CODE_BG)
                    pdf.stroke_rect(MARGIN_X + 12, pdf.y, CONTENT_W - 16, box_h, BORDER, line_width=0.5)
                    sy = pdf.y + 11.0
                    for sline in snip_lines:
                        pdf.text(MARGIN_X + 18, sy, sline[:86], font="F3", size=7.6, rgb=NAVY)
                        sy += 10.5
                    pdf.y += box_h + 4.0

            pdf.y += 6.0
        pdf.y += 4.0


def render_pdf(report: ScanReport) -> bytes:
    """Render an executive and technical Post-Quantum Readiness PDF report."""
    pdf = PDFDocument(footer_left=f"pqprobe v{report.tool_version} | Post-Quantum Readiness Report")
    _draw_header(pdf, report)
    _draw_kpi_cards(pdf, report)
    _draw_overview_table(pdf, report)
    _draw_compliance_table(pdf, report)
    _draw_findings(pdf, report)
    return pdf.to_bytes()
