"""Integration tests for KubeGuard-CI FastAPI endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_and_compare_endpoints(api_client: TestClient) -> None:
    health = api_client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert "hardened_cluster" in health.json()["examples_available"]

    comp = api_client.get("/scan/compare")
    assert comp.status_code == 200
    body = comp.json()
    assert body["insecure_cluster"]["passed"] is False
    assert body["hardened_cluster"]["passed"] is True


def test_evaluate_and_sarif_endpoints(api_client: TestClient) -> None:
    pass_res = api_client.post("/gates/evaluate", json={"cluster_profile": "hardened_cluster"})
    assert pass_res.status_code == 200
    assert pass_res.json()["passed"] is True

    fail_res = api_client.post(
        "/gates/evaluate",
        json={
            "cluster_profile": "hardened_cluster",
            "slo_metrics": {"error_rate": 0.05, "p99_latency_ms": 620.0, "error_budget_remaining": 0.1},
        },
    )
    assert fail_res.status_code == 200
    assert fail_res.json()["passed"] is False

    sarif_res = api_client.get("/sarif?cluster_profile=insecure_cluster")
    assert sarif_res.status_code == 200
    assert sarif_res.json()["version"] == "2.1.0"
    assert len(sarif_res.json()["runs"][0]["results"]) > 0
