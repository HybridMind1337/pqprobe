from __future__ import annotations

from pqprobe.models.report import ScanReport
from pqprobe.services.compliance import evaluate_compliance


def render_markdown(report: ScanReport, show_remediation: bool = False) -> str:
    lines: list[str] = [
        "# pqprobe Quantum Readiness Report",
        "",
        f"- **Overall Score:** `{report.overall_score}/100`",
        f"- **Targets Scanned:** `{len(report.results)}`",
        f"- **Generated:** `{report.generated_at}`",
        "",
        "## Compliance Summary",
        "",
        "| Framework | Control | Status | Deadline | Summary |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for chk in evaluate_compliance(report):
        lines.append(
            f"| {chk.framework} | {chk.control} | `{chk.status}` | {chk.deadline} | {chk.summary} |"
        )
    lines.append("")

    for res in report.results:
        badge = "PQC-Ready" if res.pqc_ready else "Not Ready"
        lines.append(f"## `{res.target}` ({res.target_type.value.upper()}) - {res.score}/100 ({res.grade}) [{badge}]")
        lines.append("")
        if res.error:
            lines.append(f"> Error: `{res.error}`")
            lines.append("")
            continue
        if not res.findings:
            lines.append("No quantum-readiness findings detected.")
            lines.append("")
            continue

        lines.append("| Severity | Rule | Algorithm | HNDL | Location | Summary |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in res.findings:
            hndl = "Yes" if f.hndl_risk else "No"
            lines.append(
                f"| `{f.severity.value.upper()}` | `{f.rule_id}` | `{f.algorithm or '-'}` "
                f"| {hndl} | `{f.location}` | {f.title} |"
            )
        lines.append("")

        if show_remediation:
            rems = [f for f in res.findings if f.remediation]
            if rems:
                lines.append("### Remediation")
                lines.append("")
                for f in rems:
                    assert f.remediation is not None
                    lines.append(f"- **{f.rule_id}** (`{f.location}`): {f.remediation.summary}")
                    if f.remediation.snippet:
                        lines.append("")
                        lines.append("```text")
                        lines.append(f.remediation.snippet)
                        lines.append("```")
                lines.append("")

    return "\n".join(lines)
