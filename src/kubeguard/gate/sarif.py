"""SARIF v2.1.0 exporter for GitHub Code Scanning integration."""

from __future__ import annotations

from typing import Any

from kubeguard import __version__
from kubeguard.models import GateReport, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def report_to_sarif(report: GateReport) -> dict[str, Any]:
    """Convert KubeGuard findings and RBAC escalation paths into SARIF v2.1.0."""
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_seen:
            rules_seen[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"[{finding.resource}] {finding.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, finding.line_number)},
                        }
                    }
                ],
            }
        )

    for idx, path in enumerate(report.rbac_graph.escalation_paths, start=1):
        rid = "KG-RBAC-001"
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": "RBAC Privilege-Escalation Path",
                "shortDescription": {"text": "Kubernetes RBAC privilege-escalation path detected"},
                "help": {"text": "Scope Roles to explicit read-only resources and drop wildcard/secret grants."},
                "defaultConfiguration": {"level": "error"},
            }
        results.append(
            {
                "ruleId": rid,
                "level": _SARIF_LEVEL[path.risk_level],
                "message": {
                    "text": f"Path #{idx}: {' -> '.join(path.hop_chain)} ({path.reason})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "rbac.yaml"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "KubeGuard-CI",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
