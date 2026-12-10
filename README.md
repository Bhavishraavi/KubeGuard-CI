# KubeGuard-CI

A DevSecOps and SRE release gate that checks Kubernetes manifests, Dockerfiles, RBAC privilege-escalation graphs, GitOps drift, and canary SLO thresholds before deployment.

Misconfigured containers, overly broad ServiceAccount permissions, and out-of-band `kubectl` edits often slip past basic linting. KubeGuard-CI runs static Pod/Dockerfile policies, builds a NetworkX RBAC reachability graph, diffs Git manifests against a live cluster snapshot, checks canary error-budget SLIs, and exports SARIF v2.1.0 results for CI pipelines.

![KubeGuard-CI Architecture](docs/images/architecture.png)

## What is inside

- **Kubernetes YAML scanner** (`src/kubeguard/scanners/k8s_scanner.py`): checks multi-document manifests for `privileged: true`, `hostPID`/`hostNetwork`, sensitive `hostPath` mounts (`/var/run/docker.sock`, `/`), root execution, unpinned `:latest` images, missing capabilities drops, missing resource limits or health probes, plaintext secret env literals, and namespaces without a `NetworkPolicy`.
- **Dockerfile scanner** (`src/kubeguard/scanners/docker_scanner.py`): flags mutable `:latest`/tagless base images, final stages running as root, hardcoded credentials in `ENV`/`ARG`, `curl | sh` installs, and `ADD` usage.
- **NetworkX RBAC reachability graph** (`src/kubeguard/graph/rbac_graph.py`): traces `Workload -> ServiceAccount -> RoleBinding/ClusterRoleBinding -> Role/ClusterRole` paths and catches wildcard `*`, secret read, `pods/exec`, and `bind`/`escalate`/`impersonate` chains.
- **GitOps manifest drift detector** (`src/kubeguard/drift/manifest_drift.py`): compares declared Git resources against a live cluster snapshot for image tag changes (`:debug`, `:latest`), replica skew, `securityContext` downgrades, and unmanaged live workloads.
- **Release gate, SARIF v2.1.0, API, UI, and Jenkins/GitHub Actions** (`gate/`, `api/`, `dashboard/`, `Jenkinsfile`, `.github/workflows/ci.yml`): gates builds on security counts, RBAC paths, drift, and canary error rate/p99 latency/error budget.

## Cluster Audit Comparison

Running `python scripts/run_release_gate.py` evaluates both included bundles (`examples/insecure_cluster` vs. `examples/hardened_cluster`) as well as the repo's own `Dockerfile`:

![Cluster Audit Comparison](docs/images/cluster_audit_comparison.png)

| Bundle | Critical | High | Medium | RBAC Escalations | Manifest Drift | Release Gate |
|---|---:|---:|---:|---:|---:|---|
| `examples/insecure_cluster` | 4 | 8 | 3 | 1 | 5 | `BLOCKED` |
| `examples/hardened_cluster` | 0 | 0 | 0 | 0 | 0 | `PASSED` (`7/7`) |
| `Dockerfile` (repo image) | 0 | 0 | 0 | 0 | 0 | `PASSED` |

## Quickstart

### Install

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install --no-deps -e .
```

### Run tests and CLI release gates

```bash
pytest
python scripts/run_release_gate.py

# Scan a hardened cluster bundle and export SARIF
kubeguard scan --path examples/hardened_cluster --sarif-out reports/hardened.sarif

# Inspect an insecure bundle without exiting non-zero
kubeguard scan --path examples/insecure_cluster --no-fail
```

### Start the FastAPI service or Streamlit UI

```bash
# FastAPI + Swagger UI on http://127.0.0.1:8020/docs
kubeguard serve

# Streamlit cluster posture workbench
kubeguard dashboard
```

### Docker Compose & Jenkins

```bash
docker compose up --build
```

The included `Jenkinsfile` runs `pytest` and `kubeguard scan --path examples/hardened_cluster`, archiving JSON and SARIF build artifacts.

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Service status and available cluster examples |
| `POST` | `/gates/evaluate` | Evaluate a cluster profile with optional canary SLO metrics |
| `GET` | `/scan/compare` | Compare `insecure_cluster` and `hardened_cluster` gates |
| `GET` | `/sarif` | Return SARIF v2.1.0 scan output for a cluster profile |

## Project Layout

```text
KubeGuard-CI/
├── .github/workflows/ci.yml
├── Jenkinsfile
├── config/slo_gates.yaml
├── docs/images/
├── examples/
│   ├── hardened_cluster/       # Clean K8s Deployment, NetworkPolicy, RBAC, Dockerfile
│   └── insecure_cluster/       # Intentional misconfigurations + live drift snapshot
├── scripts/
│   ├── generate_readme_charts.py
│   └── run_release_gate.py
├── src/kubeguard/
│   ├── api/main.py             # FastAPI release gate endpoints
│   ├── dashboard/app.py        # Streamlit posture & drift workbench
│   ├── drift/manifest_drift.py
│   ├── gate/                   # Gate evaluator & SARIF v2.1.0 exporter
│   ├── graph/rbac_graph.py     # NetworkX RBAC privilege-escalation paths
│   ├── scanners/               # Kubernetes YAML & Dockerfile rules
│   ├── cli.py
│   ├── config.py
│   └── models.py
└── tests/
```
