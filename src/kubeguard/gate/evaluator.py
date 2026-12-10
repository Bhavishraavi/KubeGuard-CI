"""Release gate orchestrator combining K8s/Docker policy scans, RBAC graph, drift, and SLO checks."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from kubeguard.config import GuardSettings
from kubeguard.drift.manifest_drift import detect_manifest_drift
from kubeguard.graph.rbac_graph import build_rbac_graph
from kubeguard.models import CanaryMetricsInput, GateCheck, GateReport, Severity
from kubeguard.scanners.docker_scanner import find_dockerfiles, scan_dockerfile
from kubeguard.scanners.k8s_scanner import load_k8s_documents, scan_k8s_documents


def evaluate_bundle(
    target_path: str | Path,
    live_snapshot: str | Path | None = None,
    slo_metrics: CanaryMetricsInput | None = None,
    settings: GuardSettings | None = None,
) -> GateReport:
    """Scan manifests/Dockerfiles, analyze RBAC + drift, verify SLO thresholds, and return GateReport."""
    cfg = settings or GuardSettings()
    slo_cfg = cfg.load_slo_config()
    gate_cfg = slo_cfg.get("release_gate", {})
    slo_thresh = slo_cfg.get("slo_thresholds", {})

    root = Path(target_path).resolve()
    k8s_docs = load_k8s_documents(root)
    k8s_findings = scan_k8s_documents(k8s_docs, base_dir=root)

    docker_findings = []
    for df in find_dockerfiles(root):
        docker_findings.extend(scan_dockerfile(df, base_dir=root))

    all_findings = k8s_findings + docker_findings
    counts_raw = Counter(f.severity.value for f in all_findings)
    finding_counts = {
        sev.value: int(counts_raw.get(sev.value, 0))
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    }

    rbac_graph = build_rbac_graph(k8s_docs)

    snapshot_path = Path(live_snapshot) if live_snapshot else (root / "live_snapshot.yaml")
    drift_items = detect_manifest_drift(k8s_docs, snapshot_path)
    high_crit_drift = sum(
        1 for d in drift_items if d.severity in {Severity.HIGH, Severity.CRITICAL}
    )

    slo = slo_metrics or CanaryMetricsInput()

    max_crit = int(gate_cfg.get("max_critical_findings", 0))
    max_high = int(gate_cfg.get("max_high_findings", 0))
    max_rbac = int(gate_cfg.get("max_rbac_escalation_paths", 0))
    max_drift = int(gate_cfg.get("max_high_or_critical_drift", 0))

    max_err = float(slo_thresh.get("max_error_rate", 0.01))
    max_p99 = float(slo_thresh.get("max_p99_latency_ms", 450.0))
    min_budget = float(slo_thresh.get("min_error_budget_remaining", 0.25))

    checks = [
        GateCheck(
            name="Critical Policy Findings",
            actual=float(finding_counts["critical"]),
            threshold=f"<= {max_crit}",
            passed=finding_counts["critical"] <= max_crit,
        ),
        GateCheck(
            name="High Policy Findings",
            actual=float(finding_counts["high"]),
            threshold=f"<= {max_high}",
            passed=finding_counts["high"] <= max_high,
        ),
        GateCheck(
            name="RBAC Privilege-Escalation Paths",
            actual=float(len(rbac_graph.escalation_paths)),
            threshold=f"<= {max_rbac}",
            passed=len(rbac_graph.escalation_paths) <= max_rbac,
        ),
        GateCheck(
            name="High/Critical Manifest Drift",
            actual=float(high_crit_drift),
            threshold=f"<= {max_drift}",
            passed=high_crit_drift <= max_drift,
        ),
        GateCheck(
            name="Canary Error Rate",
            actual=slo.error_rate,
            threshold=f"<= {max_err}",
            passed=slo.error_rate <= max_err,
        ),
        GateCheck(
            name="Canary p99 Latency (ms)",
            actual=slo.p99_latency_ms,
            threshold=f"<= {max_p99}",
            passed=slo.p99_latency_ms <= max_p99,
        ),
        GateCheck(
            name="SLO Error Budget Remaining",
            actual=slo.error_budget_remaining,
            threshold=f">= {min_budget}",
            passed=slo.error_budget_remaining >= min_budget,
        ),
    ]

    return GateReport(
        generated_at=datetime.now(timezone.utc),
        target_path=str(root.name),
        findings=all_findings,
        finding_counts=finding_counts,
        rbac_graph=rbac_graph,
        drift_items=drift_items,
        slo_metrics=slo,
        checks=checks,
        passed=all(c.passed for c in checks),
    )
