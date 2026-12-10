"""Click + Rich CLI for KubeGuard-CI release gates, SARIF export, and service launch."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Optional

import click
import uvicorn
from rich.console import Console
from rich.table import Table

from kubeguard.config import GuardSettings
from kubeguard.gate.evaluator import evaluate_bundle
from kubeguard.gate.sarif import report_to_sarif
from kubeguard.models import CanaryMetricsInput

console = Console()


@click.group()
def main() -> None:
    """KubeGuard-CI: Kubernetes, Dockerfile, RBAC, and Drift CI/CD Release Gate."""


@main.command()
@click.option("--path", "target_path", type=click.Path(exists=True), required=True, help="Directory or file to scan.")
@click.option("--live-snapshot", type=click.Path(exists=True), default=None, help="Optional live cluster YAML snapshot.")
@click.option("--error-rate", type=float, default=0.002, help="Canary error rate SLI.")
@click.option("--p99-ms", type=float, default=180.0, help="Canary p99 latency in ms.")
@click.option("--budget", type=float, default=0.82, help="Remaining SLO error budget ratio.")
@click.option("--sarif-out", type=click.Path(dir_okay=False), default=None, help="Write SARIF v2.1.0 report.")
@click.option("--json-out", type=click.Path(dir_okay=False), default=None, help="Write JSON gate report.")
@click.option("--no-fail", is_flag=True, help="Exit 0 even if release gate blocks.")
def scan(
    target_path: str,
    live_snapshot: Optional[str],
    error_rate: float,
    p99_ms: float,
    budget: float,
    sarif_out: Optional[str],
    json_out: Optional[str],
    no_fail: bool,
) -> None:
    """Scan Kubernetes manifests, Dockerfiles, RBAC graph, and drift against release gates."""
    slo = CanaryMetricsInput(
        error_rate=error_rate,
        p99_latency_ms=p99_ms,
        error_budget_remaining=budget,
    )
    report = evaluate_bundle(
        target_path=target_path,
        live_snapshot=live_snapshot,
        slo_metrics=slo,
        settings=GuardSettings(),
    )

    table = Table(title=f"KubeGuard-CI Gate Report ({report.target_path})")
    table.add_column("Gate Check", style="cyan")
    table.add_column("Actual", justify="right")
    table.add_column("Threshold", justify="right")
    table.add_column("Status")

    for chk in report.checks:
        badge = "[green]PASS[/green]" if chk.passed else "[red]BLOCK[/red]"
        table.add_row(chk.name, f"{chk.actual}", chk.threshold, badge)
    console.print(table)
    console.print(
        f"Findings: crit={report.finding_counts.get('critical', 0)} "
        f"high={report.finding_counts.get('high', 0)} "
        f"med={report.finding_counts.get('medium', 0)} | "
        f"RBAC escalations={len(report.rbac_graph.escalation_paths)} | "
        f"Drift={len(report.drift_items)}"
    )

    if sarif_out:
        p = Path(sarif_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report_to_sarif(report), indent=2), encoding="utf-8")

    if json_out:
        p = Path(json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(report.model_dump(mode="json"), indent=2), encoding="utf-8")

    if not report.passed and not no_fail:
        raise SystemExit(1)


@main.command()
@click.option("--host", default=None, help="Bind host.")
@click.option("--port", default=None, type=int, help="Bind port.")
def serve(host: Optional[str], port: Optional[int]) -> None:
    """Start the FastAPI release gate server."""
    cfg = GuardSettings()
    uvicorn.run("kubeguard.api.main:app", host=host or cfg.host, port=port or cfg.port, reload=False)


@main.command()
def dashboard() -> None:
    """Launch the Streamlit DevOps workbench."""
    app_path = Path(__file__).resolve().parent / "dashboard" / "app.py"
    subprocess.run([sys.executable, "-m", "streamlit", "run", str(app_path)], check=True)


if __name__ == "__main__":
    main()
