from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

import yaml

# src/symagent/config.py -> project root
ROOT = Path(os.environ.get("SYMAGENT_ROOT", Path(__file__).resolve().parents[2]))
CONFIG_PATH = Path(os.environ.get("SYMAGENT_CONFIG", ROOT / "configs" / "platform.yaml"))
DB_PATH = Path(os.environ.get("SYMAGENT_DB", ROOT / "data" / "symagent.sqlite3"))
KB_DIR = Path(os.environ.get("SYMAGENT_KB", ROOT / "kb"))
DATA_DIR = Path(os.environ.get("SYMAGENT_DATA", ROOT / "data"))
WORKSPACE_DIR = Path(os.environ.get("SYMAGENT_WORKSPACE", ROOT / "workspace"))


DEFAULTS: Dict[str, Any] = {
    "platform": {
        "name": "SymAgent",
        "version": "0.1.0",
        "language": "zh-CN",
    },
    "solver": {
        "sat_backend": "g3",
        "default_timeout": 60,
        "max_rounds": 6,
    },
    "llm": {
        "base_url": "https://api.openai.com/v1",
        "api_key": "",
        "model": "gpt-4o-mini",
        "temperature": 0.1,
        "max_tool_rounds": 12,
    },
    "web": {
        "host": "127.0.0.1",
        "port": 8000,
    },
    "research": {
        "artifact_dir": "data/artifacts",
        "report_dir": "data/reports",
    },
}


def _merge(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config() -> Dict[str, Any]:
    """Load platform.yaml and apply environment overrides."""
    cfg = _merge(DEFAULTS, {})
    if CONFIG_PATH.exists():
        raw = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
        cfg = _merge(cfg, raw)

    llm = cfg.setdefault("llm", {})
    llm["base_url"] = os.environ.get("SYMAGENT_LLM_BASE_URL", llm.get("base_url", ""))
    llm["api_key"] = os.environ.get("SYMAGENT_LLM_API_KEY", llm.get("api_key", ""))
    llm["model"] = os.environ.get("SYMAGENT_LLM_MODEL", llm.get("model", ""))
    return cfg


def ensure_dirs() -> None:
    for path in (DATA_DIR, DATA_DIR / "artifacts", DATA_DIR / "reports", WORKSPACE_DIR):
        path.mkdir(parents=True, exist_ok=True)
