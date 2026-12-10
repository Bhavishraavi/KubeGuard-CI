"""Generate README architecture diagram and cluster comparison chart from gate_comparison.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "docs" / "images"
COMP_JSON = ROOT / "reports" / "gate_comparison.json"

FONT_REG = Path(r"C:\Windows\Fonts\segoeui.ttf")
FONT_BOLD = Path(r"C:\Windows\Fonts\segoeuib.ttf")
FONT_MONO = Path(r"C:\Windows\Fonts\consola.ttf")


def _font(path: Path, size: int) -> ImageFont.FreeTypeFont:
    if path.exists():
        return ImageFont.truetype(str(path), size=size)
    return ImageFont.load_default()


def _arrow(
    draw: ImageDraw.ImageDraw,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: str = "#64748b",
    width: int = 4,
    head: int = 12,
) -> None:
    draw.line([(x1, y1), (x2, y2)], fill=color, width=width)
    if abs(x2 - x1) >= abs(y2 - y1):
        sign = 1 if x2 >= x1 else -1
        pts = [(x2, y2), (x2 - sign * head, y2 - head // 2), (x2 - sign * head, y2 + head // 2)]
    else:
        sign = 1 if y2 >= y1 else -1
        pts = [(x2, y2), (x2 - head // 2, y2 - sign * head), (x2 + head // 2, y2 - sign * head)]
    draw.polygon(pts, fill=color)


def _card(
    draw: ImageDraw.ImageDraw,
    box: tuple[int, int, int, int],
    title: str,
    lines: list[str],
    header_bg: str,
    f_title: ImageFont.FreeTypeFont,
    f_body: ImageFont.FreeTypeFont,
    border: str = "#cbd5e1",
    fill: str = "#ffffff",
) -> None:
    x0, y0, x1, y1 = box
    draw.rounded_rectangle(box, radius=16, fill=fill, outline=border, width=3)
    hh = 48
    draw.rounded_rectangle((x0, y0, x1, y0 + hh), radius=16, fill=header_bg)
    draw.rectangle((x0, y0 + hh - 14, x1, y0 + hh), fill=header_bg)
    draw.text((x0 + 18, y0 + 11), title, fill="#ffffff", font=f_title)
    cy = y0 + hh + 16
    for line in lines:
        draw.text((x0 + 18, cy), line, fill="#334155", font=f_body)
        cy += 28


def build_architecture_png() -> Path:
    w, h = 2360, 1080
    img = Image.new("RGB", (w, h), "#f8fafc")
    draw = ImageDraw.Draw(img)

    f_h1 = _font(FONT_BOLD, 42)
    f_sub = _font(FONT_REG, 24)
    f_ct = _font(FONT_BOLD, 24)
    f_cb = _font(FONT_REG, 21)
    f_mono = _font(FONT_MONO, 20)

    draw.text((70, 42), "KubeGuard-CI Pipeline Architecture", fill="#0f172a", font=f_h1)
    draw.text(
        (70, 98),
        "Kubernetes manifests, Dockerfiles, RBAC privilege graphs, GitOps drift, and canary SLO release gates",
        fill="#475569",
        font=f_sub,
    )

    _card(
        draw,
        (70, 195, 500, 465),
        "GitOps & Build Artifacts",
        [
            "Kubernetes YAML (Deployments, RBAC)",
            "NetworkPolicy manifests",
            "Dockerfiles (multi-stage checks)",
            "Live cluster snapshot YAML",
        ],
        "#1e293b",
        f_ct,
        f_cb,
    )
    _card(
        draw,
        (70, 540, 500, 770),
        "Canary Rollout Telemetry",
        [
            "Error rate SLI",
            "p99 request latency (ms)",
            "SLO error budget remaining",
        ],
        "#475569",
        f_ct,
        f_cb,
    )

    _card(
        draw,
        (600, 170, 1140, 390),
        "K8s & Dockerfile Scanners",
        [
            "Pod Security Standards (KG-K8S-001..009)",
            "Dockerfile root/tag/secret rules (KG-DOC-001..005)",
            "Namespace NetworkPolicy coverage check",
        ],
        "#1d4ed8",
        f_ct,
        f_cb,
    )
    _card(
        draw,
        (600, 430, 1140, 650),
        "NetworkX RBAC Graph",
        [
            "Workload -> ServiceAccount -> Binding -> Role",
            "Flags wildcard *, secrets, pods/exec",
            "Traces bind/escalate/impersonate chains",
        ],
        "#7c3aed",
        f_ct,
        f_cb,
    )
    _card(
        draw,
        (600, 690, 1140, 910),
        "GitOps Manifest Drift",
        [
            "Compares Git manifests vs live snapshot",
            "Detects tag drift (:debug/:latest), replicas",
            "Flags securityContext downgrades & unmanaged pods",
        ],
        "#0f766e",
        f_ct,
        f_cb,
    )

    _card(
        draw,
        (1260, 350, 1740, 690),
        "Release Gate Evaluator",
        [
            "Critical findings <= 0",
            "High findings <= 0",
            "RBAC escalation paths <= 0",
            "High/Critical drift <= 0",
            "Canary error rate, p99, error budget",
        ],
        "#be123c",
        f_ct,
        f_cb,
    )

    _card(
        draw,
        (1840, 210, 2290, 450),
        "CI/CD Integrations",
        [
            "GitHub Actions workflow",
            "Jenkins declarative pipeline",
            "SARIF v2.1.0 Code Scanning",
        ],
        "#b45309",
        f_ct,
        f_cb,
    )
    _card(
        draw,
        (1840, 530, 2290, 770),
        "Interfaces & Workbench",
        [
            "Click CLI (kubeguard scan)",
            "FastAPI service (/gates/evaluate)",
            "Streamlit Posture Workbench",
        ],
        "#334155",
        f_ct,
        f_cb,
    )

    # Clean bus from inputs -> analyzers -> gate -> outputs
    in_bus_x = 550
    draw.line([(500, 330), (in_bus_x, 330)], fill="#64748b", width=4)
    draw.line([(in_bus_x, 280), (in_bus_x, 800)], fill="#64748b", width=4)
    _arrow(draw, in_bus_x, 280, 598, 280)
    _arrow(draw, in_bus_x, 540, 598, 540)
    _arrow(draw, in_bus_x, 800, 598, 800)

    # Telemetry directly into Release Gate bottom path
    draw.line([(500, 655), (535, 655)], fill="#64748b", width=4)
    draw.line([(535, 655), (535, 955)], fill="#64748b", width=4)
    draw.line([(535, 955), (1500, 955)], fill="#64748b", width=4)
    _arrow(draw, 1500, 955, 1500, 692)

    out_bus_x = 1200
    draw.line([(1140, 280), (out_bus_x, 280)], fill="#64748b", width=4)
    draw.line([(1140, 540), (out_bus_x, 540)], fill="#64748b", width=4)
    draw.line([(1140, 800), (out_bus_x, 800)], fill="#64748b", width=4)
    draw.line([(out_bus_x, 280), (out_bus_x, 800)], fill="#64748b", width=4)
    _arrow(draw, out_bus_x, 520, 1258, 520)

    gate_bus_x = 1790
    draw.line([(1740, 520), (gate_bus_x, 520)], fill="#64748b", width=4)
    draw.line([(gate_bus_x, 330), (gate_bus_x, 650)], fill="#64748b", width=4)
    _arrow(draw, gate_bus_x, 330, 1838, 330)
    _arrow(draw, gate_bus_x, 650, 1838, 650)

    draw.text(
        (70, 1005),
        "Zero cluster credentials needed  |  SARIF v2.1.0 + Jenkinsfile + GitHub Actions ready",
        fill="#64748b",
        font=f_mono,
    )

    out = OUT_DIR / "architecture.png"
    img.resize((1573, 720), Image.Resampling.LANCZOS).save(out, optimize=True)
    return out


def build_cluster_comparison_chart(data: dict) -> Path:
    ins = data["insecure_cluster"]
    hard = data["hardened_cluster"]

    w, h = 2200, 1060
    img = Image.new("RGB", (w, h), "#ffffff")
    draw = ImageDraw.Draw(img)

    f_h1 = _font(FONT_BOLD, 38)
    f_sub = _font(FONT_REG, 22)
    f_lbl = _font(FONT_BOLD, 21)
    f_tick = _font(FONT_REG, 20)
    f_val = _font(FONT_BOLD, 20)

    draw.text((70, 42), "Release Gate Comparison: Insecure vs. Hardened Cluster", fill="#0f172a", font=f_h1)
    draw.text(
        (70, 94),
        "Automated scan counts across Kubernetes manifests, Dockerfiles, RBAC escalation paths, and drift",
        fill="#475569",
        font=f_sub,
    )

    # Legend
    draw.rounded_rectangle((70, 160, 96, 186), radius=4, fill="#dc2626")
    draw.text((108, 158), "insecure_cluster (BLOCKED)", fill="#1e293b", font=f_tick)
    draw.rounded_rectangle((420, 160, 446, 186), radius=4, fill="#059669")
    draw.text((458, 158), "hardened_cluster (PASSED)", fill="#1e293b", font=f_tick)

    metrics = [
        ("Critical\nFindings", ins["finding_counts"]["critical"], hard["finding_counts"]["critical"]),
        ("High\nFindings", ins["finding_counts"]["high"], hard["finding_counts"]["high"]),
        ("Medium\nFindings", ins["finding_counts"]["medium"], hard["finding_counts"]["medium"]),
        ("RBAC Escalation\nPaths", len(ins["rbac_graph"]["escalation_paths"]), len(hard["rbac_graph"]["escalation_paths"])),
        ("Manifest Drift\nItems", len(ins["drift_items"]), len(hard["drift_items"])),
    ]

    px0, py0, px1, py1 = 150, 240, 2100, 770
    ph = py1 - py0
    max_val = max([v for _, a, b in metrics for v in (a, b)] + [8])
    y_top = max(10, ((max_val + 1) // 2) * 2)

    for step in range(6):
        val = (y_top * step) / 5
        gy = int(py1 - (val / y_top) * ph)
        draw.line([(px0, gy), (px1, gy)], fill="#e2e8f0", width=2)
        draw.text((px0 - 50, gy - 12), f"{int(round(val))}", fill="#64748b", font=f_tick)

    draw.line([(px0, py0), (px0, py1)], fill="#94a3b8", width=3)
    draw.line([(px0, py1), (px1, py1)], fill="#94a3b8", width=3)

    gw = (px1 - px0) / len(metrics)
    bw = 96
    gap = 18

    for idx, (label, v_ins, v_hard) in enumerate(metrics):
        cx = px0 + (idx + 0.5) * gw
        x_ins = int(cx - bw - gap / 2)
        x_hard = int(cx + gap / 2)

        for bx, val, color in ((x_ins, v_ins, "#dc2626"), (x_hard, v_hard, "#059669")):
            bh = int((val / y_top) * ph)
            if val > 0:
                draw.rounded_rectangle((bx, py1 - bh, bx + bw, py1), radius=8, fill=color)
                draw.text((bx + 36, py1 - bh - 30), str(val), fill="#0f172a", font=f_val)
            else:
                draw.rectangle((bx, py1 - 4, bx + bw, py1), fill=color)
                draw.text((bx + 36, py1 - 32), "0", fill="#065f46", font=f_val)

        for li, line in enumerate(label.split("\n")):
            tw = draw.textlength(line, font=f_lbl)
            draw.text((int(cx - tw / 2), py1 + 20 + li * 28), line, fill="#0f172a", font=f_lbl)

    # Bottom status cards
    draw.rounded_rectangle((150, 895, 1080, 1005), radius=14, fill="#fef2f2", outline="#fca5a5", width=2)
    draw.text(
        (180, 920),
        f"insecure_cluster: BLOCKED ({sum(1 for c in ins['checks'] if not c['passed'])} failed checks)",
        fill="#991b1b",
        font=f_lbl,
    )
    draw.text(
        (180, 956),
        "Privileged hostPID pod, docker.sock mount, wildcard ClusterRole, :debug drift",
        fill="#7f1d1d",
        font=_font(FONT_REG, 19),
    )

    draw.rounded_rectangle((1130, 895, 2100, 1005), radius=14, fill="#ecfdf5", outline="#a7f3d0", width=2)
    draw.text(
        (1160, 920),
        f"hardened_cluster: PASSED ({sum(1 for c in hard['checks'] if c['passed'])} / {len(hard['checks'])} checks)",
        fill="#065f46",
        font=f_lbl,
    )
    draw.text(
        (1160, 956),
        "Non-root container, NetworkPolicy, least-privilege Role, zero drift, SLO green",
        fill="#064e3b",
        font=_font(FONT_REG, 19),
    )

    out = OUT_DIR / "cluster_audit_comparison.png"
    img.resize((1467, 707), Image.Resampling.LANCZOS).save(out, optimize=True)
    return out


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    data = json.loads(COMP_JSON.read_text(encoding="utf-8"))
    for p in (build_architecture_png(), build_cluster_comparison_chart(data)):
        print(f"Generated {p}")


if __name__ == "__main__":
    _ = sys.path
    main()
