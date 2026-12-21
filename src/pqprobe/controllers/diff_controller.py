from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pqprobe.models.report import DiffSummary
from pqprobe.services.diff import diff_reports
from pqprobe.utils.fs import read_text_bounded

_MAX_REPORT_BYTES = 16 * 1024 * 1024


class DiffController:
    """Loads baseline and current JSON reports and computes drift."""

    def compare_files(self, baseline_path: Path, current_path: Path) -> DiffSummary:
        baseline = self._load_json(baseline_path)
        current = self._load_json(current_path)
        return diff_reports(baseline, current)

    @staticmethod
    def _load_json(path: Path) -> dict[str, Any]:
        text = read_text_bounded(path, max_bytes=_MAX_REPORT_BYTES)
        if text is None:
            raise FileNotFoundError(f"cannot read report file: {path}")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {path}: {exc}") from exc
        if not isinstance(data, dict) or "results" not in data:
            raise ValueError(f"{path} is not a valid pqprobe JSON report")
        return data
