"""Strongly-typed schemas for policy findings, RBAC escalation paths, drift, and CI gates."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PolicyFinding(BaseModel):
    """Single security or reliability violation found in a Kubernetes manifest or Dockerfile."""

    rule_id: str
    title: str
    severity: Severity
    category: Literal["kubernetes", "dockerfile", "rbac"]
    resource: str
    file_path: str
    line_number: int = 1
    message: str
    remediation: str


class RbacEscalationPath(BaseModel):
    """Detected Kubernetes RBAC privilege-escalation path across subjects, bindings, and roles."""

    subject: str
    binding_name: str
    role_name: str
    risk_level: Severity
    reason: str
    workloads: list[str] = Field(default_factory=list)
    hop_chain: list[str] = Field(default_factory=list)


class RbacGraphSummary(BaseModel):
    """Summary of the NetworkX RBAC reachability graph and escalation paths."""

    node_count: int
    edge_count: int
    escalation_paths: list[RbacEscalationPath] = Field(default_factory=list)
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)


class DriftItem(BaseModel):
    """Difference between Git-declared manifests and live cluster snapshot."""

    resource: str
    field: str
    desired_value: str
    live_value: str
    severity: Severity
    drift_type: Literal["modified", "unmanaged_live", "missing_live"]


class CanaryMetricsInput(BaseModel):
    """Optional rollout SLO telemetry evaluated alongside manifest and security gates."""

    service_name: str = "api-gateway"
    error_rate: float = Field(default=0.002, ge=0.0, le=1.0)
    p99_latency_ms: float = Field(default=180.0, ge=0.0)
    error_budget_remaining: float = Field(default=0.82, ge=0.0, le=1.0)


class GateCheck(BaseModel):
    """Individual release-gate pass/fail assertion."""

    name: str
    actual: float
    threshold: str
    passed: bool


class GateReport(BaseModel):
    """Complete DevSecOps & SRE release-gate evaluation report."""

    generated_at: datetime
    target_path: str
    findings: list[PolicyFinding] = Field(default_factory=list)
    finding_counts: dict[str, int] = Field(default_factory=dict)
    rbac_graph: RbacGraphSummary
    drift_items: list[DriftItem] = Field(default_factory=list)
    slo_metrics: CanaryMetricsInput
    checks: list[GateCheck] = Field(default_factory=list)
    passed: bool
