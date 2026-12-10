"""Shared pytest fixtures for KubeGuard-CI."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from kubeguard.api.main import create_app
from kubeguard.config import GuardSettings

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def settings() -> GuardSettings:
    return GuardSettings(config_dir=ROOT / "config")


@pytest.fixture(scope="session")
def examples_dir() -> Path:
    return ROOT / "examples"


@pytest.fixture()
def api_client(settings: GuardSettings) -> TestClient:
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client
