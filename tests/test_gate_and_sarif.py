"""Tests for CI/CD release gates, SLO checks, and SARIF v2.1.0 export."""

from __future__ import annotations

from pathlib import Path

from kubeguard.config import GuardSettings
from kubeguard.gate.evaluator import evaluate_bundle
from kubeguard.gate.sarif import report_to_sarif
from kubeguard.models import CanaryMetricsInput


def test_release_gate_blocks_insecure_and_passes_hardened(
    examples_dir: Path,
    settings: GuardSettings,
) -> None:
    insecure = evaluate_bundle(examples_dir / "insecure_cluster", settings=settings)
    assert insecure.passed is False
    assert insecure.finding_counts["critical"] >= 3
    assert len(insecure.rbac_graph.escalation_paths) == 1

    hardened = evaluate_bundle(examples_dir / "hardened_cluster", settings=settings)
    assert hardened.passed is True
    assert all(chk.passed for chk in hardened.checks)

    # Bad canary latency/error-budget should fail release gate even on hardened manifests
    bad_slo = CanaryMetricsInput(error_rate=0.04, p99_latency_ms=700.0, error_budget_remaining=0.10)
    blocked_slo = evaluate_bundle(examples_dir / "hardened_cluster", slo_metrics=bad_slo, settings=settings)
    assert blocked_slo.passed is False


def test_sarif_export_structure(examples_dir: Path, settings: GuardSettings) -> None:
    insecure = evaluate_bundle(examples_dir / "insecure_cluster", settings=settings)
    sarif = report_to_sarif(insecure)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "KubeGuard-CI"
    assert len(run["results"]) == len(insecure.findings) + len(insecure.rbac_graph.escalation_paths)
