"""Kubernetes YAML manifest loader and Pod Security Standards / reliability scanner."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from kubeguard.models import PolicyFinding, Severity

_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
_SENSITIVE_ENV_RE = re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|token|private[_-]?key)")
_DANGEROUS_HOST_PATHS = {"/", "/var/run/docker.sock", "/etc", "/root", "/proc", "/sys"}
_DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE"}


def load_k8s_documents(
    target: Path,
    exclude_filenames: set[str] | None = None,
) -> list[tuple[Path, dict[str, Any]]]:
    """Load all Kubernetes resource documents (containing apiVersion and kind) under target."""
    excluded = exclude_filenames or {"live_snapshot.yaml", "live_snapshot.yml"}
    files = [target] if target.is_file() else sorted(
        list(target.rglob("*.yaml")) + list(target.rglob("*.yml"))
    )

    docs: list[tuple[Path, dict[str, Any]]] = []
    for path in files:
        if path.name in excluded or ".git" in path.parts:
            continue
        raw_text = path.read_text(encoding="utf-8", errors="ignore")
        for item in yaml.safe_load_all(raw_text):
            if isinstance(item, dict) and "apiVersion" in item and "kind" in item:
                docs.append((path, item))
    return docs


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return (spec.get("template") or {}).get("spec") or {}


def _resource_label(doc: dict[str, Any]) -> str:
    kind = str(doc.get("kind", "Resource"))
    meta = doc.get("metadata") or {}
    ns = meta.get("namespace", "default")
    name = meta.get("name", "unnamed")
    return f"{kind}/{ns}/{name}"


def scan_k8s_documents(
    docs: list[tuple[Path, dict[str, Any]]],
    base_dir: Path | None = None,
) -> list[PolicyFinding]:
    """Evaluate Kubernetes workloads and namespace network policies against security & reliability checks."""
    findings: list[PolicyFinding] = []
    network_policy_namespaces: set[str] = set()
    workload_docs: list[tuple[Path, dict[str, Any]]] = []

    for path, doc in docs:
        kind = str(doc.get("kind", ""))
        meta = doc.get("metadata") or {}
        ns = str(meta.get("namespace", "default"))
        if kind == "NetworkPolicy":
            network_policy_namespaces.add(ns)
        elif kind in _WORKLOAD_KINDS:
            workload_docs.append((path, doc))

    for path, doc in workload_docs:
        rel_path = str(path.relative_to(base_dir)) if base_dir and path.is_relative_to(base_dir) else str(path)
        res_name = _resource_label(doc)
        meta = doc.get("metadata") or {}
        ns = str(meta.get("namespace", "default"))
        pod_spec = _extract_pod_spec(doc)
        pod_sec = pod_spec.get("securityContext") or {}

        # KG-K8S-001: Host namespace sharing
        if pod_spec.get("hostPID") or pod_spec.get("hostNetwork") or pod_spec.get("hostIPC"):
            findings.append(
                PolicyFinding(
                    rule_id="KG-K8S-001",
                    title="Host Namespace Shared With Pod",
                    severity=Severity.CRITICAL,
                    category="kubernetes",
                    resource=res_name,
                    file_path=rel_path,
                    message="Pod enables hostPID, hostNetwork, or hostIPC.",
                    remediation="Disable hostPID, hostNetwork, and hostIPC unless required by a system CNI DaemonSet.",
                )
            )

        # KG-K8S-002: Dangerous hostPath mounts
        for vol in pod_spec.get("volumes") or []:
            hp = (vol.get("hostPath") or {}).get("path")
            if hp and (hp in _DANGEROUS_HOST_PATHS or str(hp).startswith("/var/run/docker")):
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-002",
                        title="Sensitive hostPath Volume Mount",
                        severity=Severity.CRITICAL,
                        category="kubernetes",
                        resource=res_name,
                        file_path=rel_path,
                        message=f"Volume mounts sensitive host path '{hp}'.",
                        remediation="Replace hostPath with emptyDir, ConfigMap, or a scoped PersistentVolumeClaim.",
                    )
                )

        # KG-K8S-007: Missing NetworkPolicy in workload namespace
        if ns not in network_policy_namespaces and ns != "kube-system":
            findings.append(
                PolicyFinding(
                    rule_id="KG-K8S-007",
                    title="Workload Namespace Missing NetworkPolicy",
                    severity=Severity.HIGH,
                    category="kubernetes",
                    resource=res_name,
                    file_path=rel_path,
                    message=f"Namespace '{ns}' has no NetworkPolicy restricting pod ingress/egress.",
                    remediation=f"Add a default-deny or scoped NetworkPolicy in namespace '{ns}'.",
                )
            )

        containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
        for container in containers:
            cname = str(container.get("name", "container"))
            c_sec = container.get("securityContext") or {}

            # KG-K8S-001b: Privileged container
            if c_sec.get("privileged") is True:
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-001",
                        title="Privileged Container Enabled",
                        severity=Severity.CRITICAL,
                        category="kubernetes",
                        resource=f"{res_name}:{cname}",
                        file_path=rel_path,
                        message=f"Container '{cname}' runs with securityContext.privileged=true.",
                        remediation="Remove privileged=true and grant only minimal explicitly needed capabilities.",
                    )
                )

            # KG-K8S-003: Root user or privilege escalation allowed
            run_as_non_root = c_sec.get("runAsNonRoot", pod_sec.get("runAsNonRoot"))
            run_as_user = c_sec.get("runAsUser", pod_sec.get("runAsUser"))
            allow_priv_esc = c_sec.get("allowPrivilegeEscalation", True)
            if run_as_non_root is not True or run_as_user == 0 or allow_priv_esc is True:
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-003",
                        title="Container May Run as Root or Escalate Privileges",
                        severity=Severity.HIGH,
                        category="kubernetes",
                        resource=f"{res_name}:{cname}",
                        file_path=rel_path,
                        message=f"Container '{cname}' lacks runAsNonRoot=true or allowPrivilegeEscalation=false.",
                        remediation="Set runAsNonRoot: true, non-zero runAsUser, and allowPrivilegeEscalation: false.",
                    )
                )

            # KG-K8S-004: Unpinned :latest or tagless container image
            image = str(container.get("image", ""))
            tag_part = image.rsplit("/", 1)[-1]
            if not image or ":" not in tag_part or tag_part.endswith(":latest"):
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-004",
                        title="Mutable or Unpinned Container Image Tag",
                        severity=Severity.HIGH,
                        category="kubernetes",
                        resource=f"{res_name}:{cname}",
                        file_path=rel_path,
                        message=f"Container '{cname}' uses mutable image '{image}'.",
                        remediation="Pin image to an immutable release version or SHA-256 digest.",
                    )
                )

            # KG-K8S-008: Capabilities not dropped / dangerous caps added
            caps = c_sec.get("capabilities") or {}
            dropped = {str(c).upper() for c in (caps.get("drop") or [])}
            added = {str(c).upper() for c in (caps.get("add") or [])}
            if "ALL" not in dropped or (added & _DANGEROUS_CAPS):
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-008",
                        title="Container Capabilities Not Dropped",
                        severity=Severity.HIGH,
                        category="kubernetes",
                        resource=f"{res_name}:{cname}",
                        file_path=rel_path,
                        message=f"Container '{cname}' does not drop ALL capabilities or adds risky capabilities.",
                        remediation="Set securityContext.capabilities.drop: ['ALL'].",
                    )
                )

            # KG-K8S-005: Missing resource requests/limits
            resources = container.get("resources") or {}
            if not (resources.get("limits") and resources.get("requests")):
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-005",
                        title="Missing CPU/Memory Requests and Limits",
                        severity=Severity.MEDIUM,
                        category="kubernetes",
                        resource=f"{res_name}:{cname}",
                        file_path=rel_path,
                        message=f"Container '{cname}' is missing resources.requests or resources.limits.",
                        remediation="Define explicit CPU and memory requests and limits for scheduler stability.",
                    )
                )

            # KG-K8S-006: Missing readiness/liveness probes (for long-running services)
            if doc.get("kind") in {"Deployment", "StatefulSet"} and not (
                container.get("readinessProbe") and container.get("livenessProbe")
            ):
                findings.append(
                    PolicyFinding(
                        rule_id="KG-K8S-006",
                        title="Missing Readiness or Liveness Probe",
                        severity=Severity.MEDIUM,
                        category="kubernetes",
                        resource=f"{res_name}:{cname}",
                        file_path=rel_path,
                        message=f"Container '{cname}' lacks readinessProbe and/or livenessProbe.",
                        remediation="Configure HTTP/TCP/exec readinessProbe and livenessProbe for safe rollouts.",
                    )
                )

            # KG-K8S-009: Plaintext secret literals in env
            for env_item in container.get("env") or []:
                env_name = str(env_item.get("name", ""))
                if _SENSITIVE_ENV_RE.search(env_name) and "value" in env_item and not env_item.get("valueFrom"):
                    findings.append(
                        PolicyFinding(
                            rule_id="KG-K8S-009",
                            title="Plaintext Secret Literal in Environment Variable",
                            severity=Severity.HIGH,
                            category="kubernetes",
                            resource=f"{res_name}:{cname}",
                            file_path=rel_path,
                            message=f"Env variable '{env_name}' exposes a literal value instead of secretKeyRef.",
                            remediation="Reference Kubernetes Secrets or an external secret store via valueFrom.secretKeyRef.",
                        )
                    )

    return findings
