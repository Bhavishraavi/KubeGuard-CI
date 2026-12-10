"""Centralized configuration loaded from YAML and environment variables."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


class GuardSettings(BaseSettings):
    """Application settings with safe local defaults."""

    model_config = SettingsConfigDict(env_prefix="KUBEGUARD_", extra="ignore")

    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8020
    cors_origins: str = "http://localhost:8503,http://127.0.0.1:8503"
    config_dir: Path = _project_root() / "config"

    def load_slo_config(self) -> dict[str, Any]:
        path = self.config_dir / "slo_gates.yaml"
        if not path.exists():
            return {}
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}

    def parsed_cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
