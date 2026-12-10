"""FastAPI service exposing Kubernetes/Docker posture scanning, RBAC graph, drift, and SARIF APIs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from kubeguard import __version__
from kubeguard.config import GuardSettings
from kubeguard.gate.evaluator import evaluate_bundle
from kubeguard.gate.sarif import report_to_sarif
from kubeguard.models import CanaryMetricsInput, GateReport


class EvaluateRequest(BaseModel):
    cluster_profile: Literal["insecure_cluster", "hardened_cluster"] = "hardened_cluster"
    slo_metrics: Optional[CanaryMetricsInput] = None


def _examples_root(settings: GuardSettings) -> Path:
    return settings.config_dir.parent / "examples"


def create_app(settings: Optional[GuardSettings] = None) -> FastAPI:
    """Create and configure the KubeGuard-CI FastAPI application."""
    cfg = settings or GuardSettings()
    examples_dir = _examples_root(cfg)

    application = FastAPI(
        title="KubeGuard-CI API",
        description="Kubernetes, Dockerfile, RBAC graph, and manifest drift release gate API",
        version=__version__,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @application.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "examples_available": sorted(
                p.name for p in examples_dir.iterdir() if p.is_dir()
            ) if examples_dir.exists() else [],
        }

    @application.post("/gates/evaluate", response_model=GateReport)
    def run_gate(payload: EvaluateRequest) -> GateReport:
        target = examples_dir / payload.cluster_profile
        if not target.exists():
            raise HTTPException(status_code=404, detail=f"Cluster profile not found: {payload.cluster_profile}")
        return evaluate_bundle(
            target_path=target,
            slo_metrics=payload.slo_metrics,
            settings=cfg,
        )

    @application.get("/scan/compare")
    def compare_clusters() -> dict[str, GateReport]:
        insecure = evaluate_bundle(examples_dir / "insecure_cluster", settings=cfg)
        hardened = evaluate_bundle(examples_dir / "hardened_cluster", settings=cfg)
        return {"insecure_cluster": insecure, "hardened_cluster": hardened}

    @application.get("/sarif")
    def get_sarif(
        cluster_profile: Literal["insecure_cluster", "hardened_cluster"] = Query(default="insecure_cluster"),
    ) -> dict[str, Any]:
        target = examples_dir / cluster_profile
        if not target.exists():
            raise HTTPException(status_code=404, detail=f"Cluster profile not found: {cluster_profile}")
        report = evaluate_bundle(target, settings=cfg)
        return report_to_sarif(report)

    return application


app = create_app()
