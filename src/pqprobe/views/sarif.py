from __future__ import annotations

import json
from typing import Any

from pqprobe.models.enums import Severity
from pqprobe.models.report import ScanReport

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: ScanReport) -> str:
    """Render findings as SARIF 2.1.0 for CI/CD and GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for target_res in report.results:
        for finding in target_res.findings:
            if finding.rule_id not in rules_map:
                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "properties": {
                        "tags": [
                            "security",
                            "post-quantum-cryptography",
                            *(["hndl"] if finding.hndl_risk else []),
                        ],
                    },
                }
            msg = finding.description
            if finding.remediation:
                msg = f"{msg} Remediation: {finding.remediation.summary}"

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _SARIF_LEVEL[finding.severity],
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.location},
                            }
                        }
                    ],
                    "properties": {
                        "pqprobe_severity": finding.severity.value,
                        "quantum_status": finding.status.value,
                        "algorithm": finding.algorithm,
                        "hndl_risk": finding.hndl_risk,
                    },
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pqprobe",
                        "version": report.tool_version,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
