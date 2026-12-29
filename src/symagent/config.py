from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

import yaml

# src/symagent/config.py -> project root
ROOT = Path(os.environ.get("SYMAGENT_ROOT", Path(__file__).resolve().parents[2]))
CONFIG_PATH = Path(os.environ.get("SYMAGENT_CONFIG", ROOT / "configs" / "platform.yaml"))
PROVIDERS_PATH = Path(os.environ.get("SYMAGENT_PROVIDERS", ROOT / "configs" / "providers.yaml"))
ENV_PATH = Path(os.environ.get("SYMAGENT_ENV", ROOT / ".env"))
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
        "provider": "",
        "base_url": "https://api.openai.com/v1",
        "api_key": "",
        "api_key_env": "SYMAGENT_LLM_API_KEY",
        "model": "gpt-4o-mini",
        "fast_model": "",
        "reasoning_model": "",
        "temperature": 0.1,
        "max_tokens": 8192,
        "reasoning_max_tokens": 16384,
        "max_tool_rounds": 12,
        "stream": False,
        "dynamic_tool_routing": True,
        "timeout": 180,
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


def _load_dotenv(path: Path = ENV_PATH) -> None:
    """Load simple KEY=VALUE lines without overwriting real environment vars."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def load_config() -> Dict[str, Any]:
    """Load platform.yaml, provider profile and environment overrides."""
    _load_dotenv()
    cfg = _merge(DEFAULTS, {})
    if CONFIG_PATH.exists():
        raw = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
        cfg = _merge(cfg, raw)

    llm = cfg.setdefault("llm", {})
    provider_name = os.environ.get("SYMAGENT_LLM_PROVIDER", llm.get("provider", "") or "")
    provider: Dict[str, Any] = {}
    if provider_name and PROVIDERS_PATH.exists():
        providers = (yaml.safe_load(PROVIDERS_PATH.read_text(encoding="utf-8")) or {}).get("providers", {})
        provider = providers.get(provider_name, {}) or {}

    llm["provider"] = provider_name
    llm["base_url"] = os.environ.get(
        "SYMAGENT_LLM_BASE_URL",
        provider.get("base_url", llm.get("base_url", "")),
    )
    llm["model"] = os.environ.get(
        "SYMAGENT_LLM_MODEL",
        provider.get("model", llm.get("model", "")),
    )
    llm["fast_model"] = os.environ.get(
        "SYMAGENT_LLM_FAST_MODEL",
        provider.get("fast_model", llm.get("fast_model", "") or llm["model"]),
    )
    llm["reasoning_model"] = os.environ.get(
        "SYMAGENT_LLM_REASONING_MODEL",
        provider.get("reasoning_model", llm.get("reasoning_model", "") or llm["model"]),
    )
    llm["max_tokens"] = int(
        os.environ.get("SYMAGENT_LLM_MAX_TOKENS")
        or provider.get("max_tokens")
        or llm.get("max_tokens")
        or 8192
    )
    llm["reasoning_max_tokens"] = int(
        os.environ.get("SYMAGENT_LLM_REASONING_MAX_TOKENS")
        or provider.get("reasoning_max_tokens")
        or llm.get("reasoning_max_tokens")
        or 16384
    )
    if "SYMAGENT_LLM_STREAM" in os.environ:
        llm["stream"] = os.environ["SYMAGENT_LLM_STREAM"].strip().lower() in ("1", "true", "yes", "on")
    if "SYMAGENT_DYNAMIC_TOOLS" in os.environ:
        llm["dynamic_tool_routing"] = os.environ["SYMAGENT_DYNAMIC_TOOLS"].strip().lower() in ("1", "true", "yes", "on")
    llm["supports_prefix_cache"] = bool(provider.get("supports_prefix_cache", "deepseek" in str(llm.get("base_url", "")).lower()))
    llm["supports_streaming"] = bool(provider.get("supports_streaming", True))
    key_env = os.environ.get(
        "SYMAGENT_LLM_API_KEY_ENV",
        provider.get("api_key_env", llm.get("api_key_env", "SYMAGENT_LLM_API_KEY")),
    )
    llm["api_key_env"] = key_env
    llm["api_key"] = os.environ.get("SYMAGENT_LLM_API_KEY") or os.environ.get(key_env, "") or llm.get("api_key", "")
    return cfg


def sandbox_env() -> Dict[str, str]:
    """Environment for LLM-generated workspace code.

    The process still needs PATH/PYTHONPATH, but secrets must not be readable
    from ``os.environ`` by generated code.  Network imports are blocked by the
    static guard; this closes the simpler "print the API key" path.
    """
    env = os.environ.copy()
    secret_markers = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
    for name in list(env):
        if any(marker in name.upper() for marker in secret_markers):
            env.pop(name, None)
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), env.get("PYTHONPATH", "")])
    # Prevent generated code from re-loading .env through symagent.config.
    env["SYMAGENT_ENV"] = str(WORKSPACE_DIR / ".sandbox-no-env")
    return env


def ensure_dirs() -> None:
    for path in (DATA_DIR, DATA_DIR / "artifacts", DATA_DIR / "reports", WORKSPACE_DIR):
        path.mkdir(parents=True, exist_ok=True)
