from __future__ import annotations

import json

from pqprobe.models.report import DiffSummary, ScanReport
from pqprobe.services.compliance import evaluate_compliance


def render_json(report: ScanReport) -> str:
    payload = report.to_dict()
    payload["compliance"] = [c.to_dict() for c in evaluate_compliance(report)]
    return json.dumps(payload, indent=2, sort_keys=False)


def render_diff_json(summary: DiffSummary) -> str:
    return json.dumps(summary.to_dict(), indent=2, sort_keys=False)
