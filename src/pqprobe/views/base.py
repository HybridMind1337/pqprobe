from __future__ import annotations

import os
import sys

from pqprobe.models.report import DiffSummary, ScanReport
from pqprobe.views.cbom import render_cbom
from pqprobe.views.json_view import render_diff_json, render_json
from pqprobe.views.markdown_view import render_markdown
from pqprobe.views.pdf_view import render_pdf
from pqprobe.views.sarif import render_sarif
from pqprobe.views.terminal import render_diff_terminal, render_terminal

SUPPORTED_FORMATS: tuple[str, ...] = ("terminal", "json", "cbom", "sarif", "markdown", "pdf")


def use_ansi_color(no_color_flag: bool = False, force_color: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    if force_color:
        return True
    return sys.stdout.isatty()


def render_report(
    report: ScanReport,
    fmt: str = "terminal",
    show_remediation: bool = False,
    show_compliance: bool = False,
    no_color: bool = False,
    force_color: bool = False,
) -> str:
    key = fmt.lower()
    if key == "terminal":
        return render_terminal(
            report,
            show_remediation=show_remediation,
            show_compliance=show_compliance,
            color=use_ansi_color(no_color, force_color=force_color),
        )
    if key == "json":
        return render_json(report)
    if key == "cbom":
        return render_cbom(report)
    if key == "sarif":
        return render_sarif(report)
    if key == "markdown":
        return render_markdown(report, show_remediation=show_remediation)
    if key == "pdf":
        raise ValueError("PDF is binary; use render_report_bytes()")
    raise ValueError(f"unsupported output format: {fmt}")


def render_report_bytes(
    report: ScanReport,
    fmt: str = "pdf",
    show_remediation: bool = False,
    show_compliance: bool = False,
    no_color: bool = False,
    force_color: bool = False,
) -> bytes:
    if fmt.lower() == "pdf":
        return render_pdf(report)
    return (
        render_report(
            report,
            fmt=fmt,
            show_remediation=show_remediation,
            show_compliance=show_compliance,
            no_color=no_color,
            force_color=force_color,
        )
        + "\n"
    ).encode("utf-8")


def render_diff(
    summary: DiffSummary,
    fmt: str = "terminal",
    no_color: bool = False,
) -> str:
    key = fmt.lower()
    if key == "json":
        return render_diff_json(summary)
    if key == "terminal":
        return render_diff_terminal(summary, color=use_ansi_color(no_color))
    raise ValueError(f"diff supports 'terminal' or 'json', got: {fmt}")
