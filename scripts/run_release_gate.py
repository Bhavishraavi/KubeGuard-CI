"""CI script comparing insecure vs. hardened cluster gates and checking self-repo Dockerfile."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from kubeguard.config import GuardSettings
from kubeguard.gate.evaluator import evaluate_bundle
from kubeguard.gate.sarif import report_to_sarif


def main() -> int:
    cfg = GuardSettings()
    insecure = evaluate_bundle(ROOT / "examples" / "insecure_cluster", settings=cfg)
    hardened = evaluate_bundle(ROOT / "examples" / "hardened_cluster", settings=cfg)
    self_docker = evaluate_bundle(ROOT / "Dockerfile", settings=cfg)

    out_dir = ROOT / "reports"
    out_dir.mkdir(exist_ok=True)
    (out_dir / "gate_comparison.json").write_text(
        json.dumps(
            {
                "insecure_cluster": insecure.model_dump(mode="json"),
                "hardened_cluster": hardened.model_dump(mode="json"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (out_dir / "insecure_cluster.sarif").write_text(
        json.dumps(report_to_sarif(insecure), indent=2),
        encoding="utf-8",
    )

    print(
        f"Insecure Cluster: passed={insecure.passed} counts={insecure.finding_counts} "
        f"rbac_paths={len(insecure.rbac_graph.escalation_paths)} drift={len(insecure.drift_items)}"
    )
    print(
        f"Hardened Cluster: passed={hardened.passed} counts={hardened.finding_counts} "
        f"rbac_paths={len(hardened.rbac_graph.escalation_paths)} drift={len(hardened.drift_items)}"
    )
    print(f"Repo Dockerfile Gate: passed={self_docker.passed} counts={self_docker.finding_counts}")

    ok = (not insecure.passed) and hardened.passed and self_docker.passed
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
