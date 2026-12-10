"""Streamlit DevOps Release Gate, RBAC Graph, and Manifest Drift Workbench."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from kubeguard.config import GuardSettings
from kubeguard.gate.evaluator import evaluate_bundle
from kubeguard.models import CanaryMetricsInput

st.set_page_config(
    page_title="KubeGuard-CI Workbench",
    page_icon=":gear:",
    layout="wide",
)


def main() -> None:
    cfg = GuardSettings()
    examples_dir = cfg.config_dir.parent / "examples"

    st.title("KubeGuard-CI: Kubernetes & CI/CD Release Gate Workbench")
    st.caption(
        "Evaluates Kubernetes manifests, Dockerfiles, NetworkX RBAC privilege-escalation paths, "
        "GitOps cluster drift, and canary SLO burn thresholds."
    )

    with st.sidebar:
        st.header("Release Candidate Controls")
        profile = st.selectbox("Cluster Profile", ["insecure_cluster", "hardened_cluster"])
        err_rate = st.slider("Canary Error Rate", min_value=0.0, max_value=0.05, value=0.002, step=0.001)
        p99_ms = st.slider("Canary p99 Latency (ms)", min_value=50.0, max_value=800.0, value=180.0, step=10.0)
        budget = st.slider("Error Budget Remaining", min_value=0.0, max_value=1.0, value=0.82, step=0.02)

        if st.button("Evaluate Release Gate", type="primary", width="stretch"):
            slo = CanaryMetricsInput(
                error_rate=err_rate,
                p99_latency_ms=p99_ms,
                error_budget_remaining=budget,
            )
            st.session_state["gate_report"] = evaluate_bundle(
                examples_dir / profile,
                slo_metrics=slo,
                settings=cfg,
            )

        if st.button("Compare Insecure vs. Hardened", width="stretch"):
            st.session_state["compare_reports"] = {
                "insecure": evaluate_bundle(examples_dir / "insecure_cluster", settings=cfg),
                "hardened": evaluate_bundle(examples_dir / "hardened_cluster", settings=cfg),
            }

    report = st.session_state.get("gate_report")
    compare = st.session_state.get("compare_reports")

    tab_gate, tab_findings, tab_rbac_drift = st.tabs(
        ["Release Gate & SLO Checks", "Policy Findings", "RBAC Escalation & Drift"]
    )

    with tab_gate:
        if report is None:
            st.info("Click **Evaluate Release Gate** in the sidebar to inspect a cluster bundle.")
        else:
            st.subheader(f"Gate Decision ({report.target_path}): {'PASSED' if report.passed else 'BLOCKED'}")
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Critical Findings", report.finding_counts.get("critical", 0))
            c2.metric("High Findings", report.finding_counts.get("high", 0))
            c3.metric("RBAC Escalation Paths", len(report.rbac_graph.escalation_paths))
            c4.metric("Manifest Drift Items", len(report.drift_items))

            st.dataframe(pd.DataFrame([c.model_dump() for c in report.checks]), width="stretch", hide_index=True)

        if compare:
            st.subheader("Profile Comparison")
            comp_rows = [
                {
                    "Profile": name,
                    "Passed": r.passed,
                    "Critical": r.finding_counts.get("critical", 0),
                    "High": r.finding_counts.get("high", 0),
                    "Medium": r.finding_counts.get("medium", 0),
                    "RBAC Escalations": len(r.rbac_graph.escalation_paths),
                    "Drift Items": len(r.drift_items),
                }
                for name, r in compare.items()
            ]
            st.dataframe(pd.DataFrame(comp_rows), width="stretch", hide_index=True)

    with tab_findings:
        if report and report.findings:
            st.dataframe(pd.DataFrame([f.model_dump() for f in report.findings]), width="stretch", hide_index=True)
        elif report:
            st.success("No policy violations detected in this bundle.")
        else:
            st.info("Run an evaluation to list Kubernetes and Dockerfile findings.")

    with tab_rbac_drift:
        if report:
            st.subheader("RBAC Privilege-Escalation Paths")
            if report.rbac_graph.escalation_paths:
                st.dataframe(
                    pd.DataFrame([p.model_dump() for p in report.rbac_graph.escalation_paths]),
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.success("No RBAC privilege-escalation paths detected.")

            st.subheader("GitOps Manifest vs. Live Snapshot Drift")
            if report.drift_items:
                st.dataframe(
                    pd.DataFrame([d.model_dump() for d in report.drift_items]),
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.success("Live cluster snapshot matches Git manifests.")
        else:
            st.info("Run an evaluation to view RBAC escalation paths and manifest drift.")


if __name__ == "__main__":
    main()
