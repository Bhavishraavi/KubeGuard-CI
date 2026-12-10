"""Dockerfile static security and build-hygiene scanner."""

from __future__ import annotations

import re
from pathlib import Path

from kubeguard.models import PolicyFinding, Severity

_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:^|[\s_])(?:password|passwd|secret|api[_-]?key|aws_secret_access_key|private_key|token)\s*(?:=|\s)\s*['\"]?[^\s'\"]+"
)
_PIPE_SHELL_RE = re.compile(r"(?i)(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh)\b")


def find_dockerfiles(target: Path) -> list[Path]:
    """Locate Dockerfiles under target path."""
    if target.is_file():
        return [target] if "dockerfile" in target.name.lower() else []
    results: list[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.name == "Dockerfile" or path.name.endswith(".Dockerfile"):
            results.append(path)
    return results


def _logical_instructions(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued Dockerfile lines while preserving starting line numbers."""
    instructions: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for line_no, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = line_no
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            instructions.append((start_line, buf.strip()))
            buf = ""
    if buf.strip():
        instructions.append((start_line, buf.strip()))
    return instructions


def scan_dockerfile(path: Path, base_dir: Path | None = None) -> list[PolicyFinding]:
    """Evaluate a Dockerfile for root execution, unpinned tags, secret literals, and risky commands."""
    rel_path = str(path.relative_to(base_dir)) if base_dir and path.is_relative_to(base_dir) else str(path)
    instructions = _logical_instructions(path.read_text(encoding="utf-8", errors="ignore"))
    findings: list[PolicyFinding] = []

    stages: list[dict[str, object]] = []
    stage_aliases: set[str] = set()

    for line_no, stmt in instructions:
        parts = stmt.split(None, 1)
        op = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""

        if op == "FROM":
            tokens = arg.split()
            # Handle optional --platform=... flag
            img_tok = next((t for t in tokens if not t.startswith("--")), "")
            if " AS " in arg.upper():
                alias = arg.rsplit(None, 1)[-1].lower()
                stage_aliases.add(alias)
            stages.append({"line": line_no, "image": img_tok, "users": []})

            if img_tok.lower() != "scratch" and img_tok.lower() not in stage_aliases:
                img_name = img_tok.rsplit("/", 1)[-1]
                if ":" not in img_name or img_name.endswith(":latest"):
                    findings.append(
                        PolicyFinding(
                            rule_id="KG-DOC-001",
                            title="Unpinned Base Image Tag in Dockerfile",
                            severity=Severity.HIGH,
                            category="dockerfile",
                            resource=rel_path,
                            file_path=rel_path,
                            line_number=line_no,
                            message=f"FROM instruction uses mutable base image '{img_tok}'.",
                            remediation="Pin FROM to an explicit version tag or SHA-256 digest.",
                        )
                    )

        elif op == "USER" and stages:
            stages[-1]["users"].append((line_no, arg.strip()))  # type: ignore[attr-defined]

        elif op in {"ENV", "ARG"} and _SECRET_ASSIGN_RE.search(arg):
            findings.append(
                PolicyFinding(
                    rule_id="KG-DOC-003",
                    title="Hardcoded Credential or Secret in Dockerfile",
                    severity=Severity.CRITICAL,
                    category="dockerfile",
                    resource=rel_path,
                    file_path=rel_path,
                    line_number=line_no,
                    message=f"{op} sets a sensitive literal credential.",
                    remediation="Inject secrets at runtime via orchestrator Secrets rather than image build layers.",
                )
            )

        elif op == "RUN" and _PIPE_SHELL_RE.search(arg):
            findings.append(
                PolicyFinding(
                    rule_id="KG-DOC-004",
                    title="Unverified Remote Script Piped to Shell",
                    severity=Severity.HIGH,
                    category="dockerfile",
                    resource=rel_path,
                    file_path=rel_path,
                    line_number=line_no,
                    message="RUN instruction pipes curl/wget output directly into a shell.",
                    remediation="Download artifacts explicitly, verify SHA-256 checksums, then execute.",
                )
            )

        elif op == "ADD" and not arg.startswith("--chown"):
            findings.append(
                PolicyFinding(
                    rule_id="KG-DOC-005",
                    title="ADD Used Instead of COPY",
                    severity=Severity.MEDIUM,
                    category="dockerfile",
                    resource=rel_path,
                    file_path=rel_path,
                    line_number=line_no,
                    message="Dockerfile uses ADD which auto-extracts archives and fetches remote URLs.",
                    remediation="Use COPY for local build-context files.",
                )
            )

    if stages:
        final_stage = stages[-1]
        users: list[tuple[int, str]] = final_stage["users"]  # type: ignore[assignment]
        last_user = users[-1][1].lower() if users else None
        last_line = users[-1][0] if users else int(final_stage["line"])  # type: ignore[arg-type]
        if last_user is None or last_user in {"root", "0", "0:0"}:
            findings.append(
                PolicyFinding(
                    rule_id="KG-DOC-002",
                    title="Container Image Runs as Root User",
                    severity=Severity.HIGH,
                    category="dockerfile",
                    resource=rel_path,
                    file_path=rel_path,
                    line_number=last_line,
                    message="Final Dockerfile stage lacks a non-root USER instruction.",
                    remediation="Create and switch to a dedicated non-root USER before ENTRYPOINT/CMD.",
                )
            )

    return findings
