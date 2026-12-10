"""NetworkX Kubernetes RBAC reachability graph and privilege-escalation detector."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import networkx as nx

from kubeguard.models import RbacEscalationPath, RbacGraphSummary, Severity

_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}


def _analyze_role_rules(rules: list[dict[str, Any]]) -> tuple[Severity | None, str]:
    """Identify dangerous RBAC permission patterns inside Role/ClusterRole rules."""
    for rule in rules:
        verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
        resources = {str(r).lower() for r in (rule.get("resources") or [])}

        if "*" in verbs and ("*" in resources or "secrets" in resources):
            return Severity.CRITICAL, "Wildcard verb '*' on wildcard or secrets resources (cluster-admin equivalent)"
        if "*" in verbs:
            return Severity.CRITICAL, f"Wildcard verb '*' granted on {sorted(resources)}"
        if "*" in resources:
            return Severity.CRITICAL, f"Wildcard resource '*' granted with verbs {sorted(verbs)}"
        if "secrets" in resources and (verbs & {"get", "list", "watch"}):
            return Severity.HIGH, "Can read cluster Secrets (get/list/watch)"
        if "pods/exec" in resources and ("create" in verbs or "get" in verbs):
            return Severity.HIGH, "Can exec into running Pods (pods/exec)"
        if verbs & {"bind", "escalate", "impersonate"}:
            return Severity.CRITICAL, f"Privileged RBAC escalation verb(s): {sorted(verbs & {'bind', 'escalate', 'impersonate'})}"
        if (resources & {"clusterrolebindings", "rolebindings"}) and ("create" in verbs or "patch" in verbs or "update" in verbs):
            return Severity.CRITICAL, "Can create or mutate RBAC RoleBindings to escalate privileges"

    return None, ""


def build_rbac_graph(docs: list[tuple[Path, dict[str, Any]]]) -> RbacGraphSummary:
    """Build a directed RBAC graph linking workloads, subjects, bindings, and risky roles."""
    graph = nx.DiGraph()
    roles: dict[tuple[str, str, str], tuple[Severity | None, str]] = {}
    bindings: list[dict[str, Any]] = []
    sa_workloads: dict[tuple[str, str], list[str]] = defaultdict(list)

    for _, doc in docs:
        kind = str(doc.get("kind", ""))
        meta = doc.get("metadata") or {}
        ns = str(meta.get("namespace", "default"))
        name = str(meta.get("name", "unnamed"))

        if kind in {"Role", "ClusterRole"}:
            scope = "cluster" if kind == "ClusterRole" else ns
            risk, reason = _analyze_role_rules(list(doc.get("rules") or []))
            roles[(kind, scope, name)] = (risk, reason)
            node_id = f"{kind}:{scope}/{name}"
            graph.add_node(node_id, kind=kind, label=name, risk=risk.value if risk else "none")

        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            bindings.append(doc)

        elif kind in _WORKLOAD_KINDS:
            spec = (doc.get("spec") or {}) if kind == "Pod" else (((doc.get("spec") or {}).get("template") or {}).get("spec") or {})
            sa = str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")
            sa_workloads[(ns, sa)].append(f"{kind}/{ns}/{name}")

    escalation_paths: list[RbacEscalationPath] = []

    for binding in bindings:
        b_kind = str(binding.get("kind"))
        b_meta = binding.get("metadata") or {}
        b_ns = str(b_meta.get("namespace", "default"))
        b_name = str(b_meta.get("name", "unnamed"))
        binding_node = f"{b_kind}:{b_ns}/{b_name}"
        graph.add_node(binding_node, kind=b_kind, label=b_name)

        role_ref = binding.get("roleRef") or {}
        ref_kind = str(role_ref.get("kind", "Role"))
        ref_name = str(role_ref.get("name", ""))
        ref_scope = "cluster" if ref_kind == "ClusterRole" else b_ns
        role_node = f"{ref_kind}:{ref_scope}/{ref_name}"
        if not graph.has_node(role_node):
            graph.add_node(role_node, kind=ref_kind, label=ref_name, risk="none")
        graph.add_edge(binding_node, role_node, relation="grants")

        risk, reason = roles.get((ref_kind, ref_scope, ref_name), (None, ""))
        if ref_name == "cluster-admin" and risk is None:
            risk = Severity.CRITICAL
            reason = "Bound to built-in cluster-admin ClusterRole"

        for subj in binding.get("subjects") or []:
            s_kind = str(subj.get("kind", "ServiceAccount"))
            s_name = str(subj.get("name", "unknown"))
            s_ns = str(subj.get("namespace", b_ns))
            subj_node = f"{s_kind}:{s_ns}/{s_name}"
            graph.add_node(subj_node, kind=s_kind, label=s_name)
            graph.add_edge(subj_node, binding_node, relation="bound_via")

            workloads = sa_workloads.get((s_ns, s_name), []) if s_kind == "ServiceAccount" else []
            for wl in workloads:
                wl_node = f"Workload:{wl}"
                graph.add_node(wl_node, kind="Workload", label=wl)
                graph.add_edge(wl_node, subj_node, relation="uses_sa")

            if risk is not None:
                chain = ([f"Workload:{workloads[0]}"] if workloads else []) + [
                    subj_node,
                    binding_node,
                    role_node,
                ]
                escalation_paths.append(
                    RbacEscalationPath(
                        subject=f"{s_kind}/{s_ns}/{s_name}",
                        binding_name=f"{b_kind}/{b_name}",
                        role_name=f"{ref_kind}/{ref_name}",
                        risk_level=risk,
                        reason=reason,
                        workloads=workloads,
                        hop_chain=chain,
                    )
                )

    return RbacGraphSummary(
        node_count=graph.number_of_nodes(),
        edge_count=graph.number_of_edges(),
        escalation_paths=escalation_paths,
        nodes=[{"id": n, **attrs} for n, attrs in graph.nodes(data=True)],
        edges=[{"source": u, "target": v, **attrs} for u, v, attrs in graph.edges(data=True)],
    )
