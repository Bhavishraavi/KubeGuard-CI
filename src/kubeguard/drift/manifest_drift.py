"""GitOps manifest drift detector comparing Git-declared workloads against a live snapshot."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from kubeguard.models import DriftItem, Severity

_TRACKED_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Service"}


def _key(doc: dict[str, Any]) -> tuple[str, str, str]:
    meta = doc.get("metadata") or {}
    return (
        str(doc.get("kind", "")),
        str(meta.get("namespace", "default")),
        str(meta.get("name", "unnamed")),
    )


def _format_key(k: tuple[str, str, str]) -> str:
    return f"{k[0]}/{k[1]}/{k[2]}"


def _containers_map(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    template_spec = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
    return {str(c.get("name", f"c{idx}")): c for idx, c in enumerate(template_spec.get("containers") or [])}


def detect_manifest_drift(
    desired_docs: list[tuple[Path, dict[str, Any]]],
    live_snapshot_path: Path,
) -> list[DriftItem]:
    """Compare desired Git manifests against a live cluster YAML snapshot."""
    if not live_snapshot_path.exists():
        return []

    live_docs = [
        item
        for item in yaml.safe_load_all(live_snapshot_path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(item, dict) and item.get("kind") in _TRACKED_KINDS
    ]

    desired_map = {_key(doc): doc for _, doc in desired_docs if doc.get("kind") in _TRACKED_KINDS}
    live_map = {_key(doc): doc for doc in live_docs}

    items: list[DriftItem] = []

    for res_key, live_doc in live_map.items():
        if res_key not in desired_map:
            items.append(
                DriftItem(
                    resource=_format_key(res_key),
                    field="resource",
                    desired_value="absent",
                    live_value="present",
                    severity=Severity.HIGH,
                    drift_type="unmanaged_live",
                )
            )
            continue

        desired_doc = desired_map[res_key]
        res_label = _format_key(res_key)

        if res_key[0] == "Deployment":
            d_rep = str((desired_doc.get("spec") or {}).get("replicas", 1))
            l_rep = str((live_doc.get("spec") or {}).get("replicas", 1))
            if d_rep != l_rep:
                items.append(
                    DriftItem(
                        resource=res_label,
                        field="spec.replicas",
                        desired_value=d_rep,
                        live_value=l_rep,
                        severity=Severity.MEDIUM,
                        drift_type="modified",
                    )
                )

            d_containers = _containers_map(desired_doc)
            l_containers = _containers_map(live_doc)
            for cname, d_c in d_containers.items():
                l_c = l_containers.get(cname)
                if not l_c:
                    continue
                d_img = str(d_c.get("image", ""))
                l_img = str(l_c.get("image", ""))
                if d_img != l_img:
                    sev = Severity.HIGH if (l_img.endswith(":latest") or "debug" in l_img) else Severity.MEDIUM
                    items.append(
                        DriftItem(
                            resource=f"{res_label}:{cname}",
                            field="image",
                            desired_value=d_img,
                            live_value=l_img,
                            severity=sev,
                            drift_type="modified",
                        )
                    )

                d_sec = d_c.get("securityContext") or {}
                l_sec = l_c.get("securityContext") or {}
                if bool(d_sec.get("privileged", False)) != bool(l_sec.get("privileged", False)):
                    items.append(
                        DriftItem(
                            resource=f"{res_label}:{cname}",
                            field="securityContext.privileged",
                            desired_value=str(bool(d_sec.get("privileged", False))),
                            live_value=str(bool(l_sec.get("privileged", False))),
                            severity=Severity.CRITICAL,
                            drift_type="modified",
                        )
                    )
                d_nonroot = d_sec.get("runAsNonRoot", "unset")
                l_nonroot = l_sec.get("runAsNonRoot", "unset")
                if str(d_nonroot) != str(l_nonroot):
                    items.append(
                        DriftItem(
                            resource=f"{res_label}:{cname}",
                            field="securityContext.runAsNonRoot",
                            desired_value=str(d_nonroot),
                            live_value=str(l_nonroot),
                            severity=Severity.HIGH,
                            drift_type="modified",
                        )
                    )

    for res_key in desired_map:
        if res_key not in live_map:
            items.append(
                DriftItem(
                    resource=_format_key(res_key),
                    field="resource",
                    desired_value="present",
                    live_value="missing",
                    severity=Severity.MEDIUM,
                    drift_type="missing_live",
                )
            )

    return items
