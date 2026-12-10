"""Tests for NetworkX RBAC privilege-escalation graph and manifest drift detection."""

from __future__ import annotations

from pathlib import Path

from kubeguard.drift.manifest_drift import detect_manifest_drift
from kubeguard.graph.rbac_graph import build_rbac_graph
from kubeguard.scanners.k8s_scanner import load_k8s_documents


def test_rbac_graph_detects_workload_escalation_chain(examples_dir: Path) -> None:
    ins_docs = load_k8s_documents(examples_dir / "insecure_cluster")
    graph = build_rbac_graph(ins_docs)
    assert graph.node_count >= 4
    assert len(graph.escalation_paths) == 1
    path = graph.escalation_paths[0]
    assert path.risk_level.value == "critical"
    assert "Deployment/payments/legacy-payments-api" in path.workloads
    assert any("Workload:" in hop for hop in path.hop_chain)

    hard_docs = load_k8s_documents(examples_dir / "hardened_cluster")
    hard_graph = build_rbac_graph(hard_docs)
    assert hard_graph.escalation_paths == []


def test_manifest_drift_detects_modified_and_unmanaged_resources(examples_dir: Path) -> None:
    ins_dir = examples_dir / "insecure_cluster"
    ins_docs = load_k8s_documents(ins_dir)
    drift = detect_manifest_drift(ins_docs, ins_dir / "live_snapshot.yaml")
    fields = {d.field for d in drift}
    types = {d.drift_type for d in drift}
    assert {"spec.replicas", "image", "securityContext.privileged", "securityContext.runAsNonRoot"}.issubset(fields)
    assert {"modified", "unmanaged_live"}.issubset(types)

    hard_dir = examples_dir / "hardened_cluster"
    hard_docs = load_k8s_documents(hard_dir)
    assert detect_manifest_drift(hard_docs, hard_dir / "live_snapshot.yaml") == []
