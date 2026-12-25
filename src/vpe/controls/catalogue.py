"""Load and query the compensating-control catalogue."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_controls_config(path: str | Path | None = None) -> dict[str, Any]:
    if path is None:
        candidates = [
            Path(__file__).resolve().parents[3] / "config" / "controls.yaml",
            Path("config/controls.yaml"),
        ]
        for c in candidates:
            if c.exists():
                path = c
                break
        if path is None:
            raise FileNotFoundError("config/controls.yaml not found")
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def all_controls(path: str | Path | None = None) -> list[dict[str, Any]]:
    cfg = load_controls_config(path)
    return list(cfg.get("controls") or [])


def control_by_id(control_id: str, path: str | Path | None = None) -> dict[str, Any] | None:
    for c in all_controls(path):
        if c.get("id") == control_id:
            return c
    return None
