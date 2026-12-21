from __future__ import annotations

from typing import Any

from pqprobe.models.report import DiffEntry, DiffSummary


def _index_findings(report_data: dict[str, Any]) -> dict[str, DiffEntry]:
    index: dict[str, DiffEntry] = {}
    for res in report_data.get("results", []):
        for f in res.get("findings", []):
            rule_id = str(f.get("rule_id", ""))
            location = str(f.get("location", ""))
            algorithm = str(f.get("algorithm", ""))
            fp = f"{rule_id}|{location}|{algorithm}"
            index[fp] = DiffEntry(
                fingerprint=fp,
                rule_id=rule_id,
                severity=str(f.get("severity", "info")),
                location=location,
                title=str(f.get("title", "")),
                algorithm=algorithm,
            )
    return index


def diff_reports(baseline: dict[str, Any], current: dict[str, Any]) -> DiffSummary:
    base_idx = _index_findings(baseline)
    curr_idx = _index_findings(current)

    resolved = [entry for fp, entry in base_idx.items() if fp not in curr_idx]
    introduced = [entry for fp, entry in curr_idx.items() if fp not in base_idx]
    unchanged = len(base_idx.keys() & curr_idx.keys())

    base_score = int(baseline.get("overall_score", 0))
    curr_score = int(current.get("overall_score", 0))

    resolved.sort(key=lambda e: (e.rule_id, e.location))
    introduced.sort(key=lambda e: (e.rule_id, e.location))

    return DiffSummary(
        baseline_score=base_score,
        current_score=curr_score,
        score_delta=curr_score - base_score,
        resolved=resolved,
        introduced=introduced,
        unchanged_count=unchanged,
    )
