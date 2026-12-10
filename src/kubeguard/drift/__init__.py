"""GitOps manifest drift detection."""

from __future__ import annotations

from .manifest_drift import detect_manifest_drift

__all__ = ["detect_manifest_drift"]
