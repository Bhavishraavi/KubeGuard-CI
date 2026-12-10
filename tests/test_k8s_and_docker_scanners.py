"""Tests for Kubernetes manifest and Dockerfile scanners."""

from __future__ import annotations

from pathlib import Path

from kubeguard.scanners.docker_scanner import scan_dockerfile
from kubeguard.scanners.k8s_scanner import load_k8s_documents, scan_k8s_documents


def test_insecure_and_hardened_k8s_scans(examples_dir: Path) -> None:
    ins_dir = examples_dir / "insecure_cluster"
    ins_docs = load_k8s_documents(ins_dir)
    ins_findings = scan_k8s_documents(ins_docs, base_dir=ins_dir)
    rule_ids = {f.rule_id for f in ins_findings}
    assert {"KG-K8S-001", "KG-K8S-002", "KG-K8S-003", "KG-K8S-004", "KG-K8S-007", "KG-K8S-009"}.issubset(rule_ids)

    hard_dir = examples_dir / "hardened_cluster"
    hard_docs = load_k8s_documents(hard_dir)
    hard_findings = scan_k8s_documents(hard_docs, base_dir=hard_dir)
    assert hard_findings == []


def test_insecure_and_hardened_dockerfiles(examples_dir: Path) -> None:
    ins_df = examples_dir / "insecure_cluster" / "Dockerfile"
    ins_findings = scan_dockerfile(ins_df, base_dir=examples_dir)
    df_rules = {f.rule_id for f in ins_findings}
    assert {"KG-DOC-001", "KG-DOC-002", "KG-DOC-003", "KG-DOC-004", "KG-DOC-005"}.issubset(df_rules)

    hard_df = examples_dir / "hardened_cluster" / "Dockerfile"
    assert scan_dockerfile(hard_df, base_dir=examples_dir) == []
