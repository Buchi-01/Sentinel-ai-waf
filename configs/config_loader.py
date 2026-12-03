"""
Centralised configuration loader for SentinelAI-WAF.

Loads configs/settings.yaml once and exposes it as a cached, dotted-access
object so every module reads the exact same configuration snapshot without
re-parsing the file on every import.
"""

from __future__ import annotations

import os
import threading
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "configs" / "settings.yaml"


class DotDict(dict):
    """Dictionary that also supports attribute-style access, recursively."""

    def __getattr__(self, item: str) -> Any:
        try:
            value = self[item]
        except KeyError as exc:
            raise AttributeError(item) from exc
        if isinstance(value, dict) and not isinstance(value, DotDict):
            value = DotDict(value)
            self[item] = value
        return value

    def __setattr__(self, key: str, value: Any) -> None:
        self[key] = value


class SentinelConfig:
    """Thread-safe singleton wrapper around the parsed YAML configuration."""

    _instance: "SentinelConfig | None" = None
    _lock = threading.Lock()

    def __new__(cls, config_path: str | Path | None = None) -> "SentinelConfig":
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._load(config_path)
        return cls._instance

    def _load(self, config_path: str | Path | None) -> None:
        path = Path(config_path) if config_path else Path(
            os.environ.get("SENTINEL_CONFIG_PATH", DEFAULT_CONFIG_PATH)
        )
        with open(path, "r", encoding="utf-8") as fh:
            raw: Dict[str, Any] = yaml.safe_load(fh)
        self._data = DotDict(raw)
        self._root = PROJECT_ROOT

    @property
    def data(self) -> DotDict:
        return self._data

    def resolve_path(self, relative_path: str) -> Path:
        """Resolve a path from settings.yaml relative to the project root."""
        return self._root / relative_path

    def reload(self, config_path: str | Path | None = None) -> None:
        self._load(config_path)


@lru_cache(maxsize=1)
def get_config() -> SentinelConfig:
    return SentinelConfig()
