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
        "hybrid_deepseek": False,
        "fallback_providers": [],
        "context_budget_chars": 96000,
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
    if "SYMAGENT_HYBRID_DEEPSEEK" in os.environ:
        llm["hybrid_deepseek"] = os.environ["SYMAGENT_HYBRID_DEEPSEEK"].strip().lower() in ("1", "true", "yes", "on")
    if "SYMAGENT_LLM_FALLBACK_PROVIDERS" in os.environ:
        raw_fb = os.environ["SYMAGENT_LLM_FALLBACK_PROVIDERS"]
        llm["fallback_providers"] = [p.strip() for p in raw_fb.split(",") if p.strip()]
    elif isinstance(llm.get("fallback_providers"), str):
        llm["fallback_providers"] = [p.strip() for p in llm["fallback_providers"].split(",") if p.strip()]
    elif not isinstance(llm.get("fallback_providers"), list):
        llm["fallback_providers"] = []
    if "SYMAGENT_CONTEXT_BUDGET_CHARS" in os.environ:
        try:
            llm["context_budget_chars"] = max(16000, int(os.environ["SYMAGENT_CONTEXT_BUDGET_CHARS"]))
        except ValueError:
            pass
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


def list_providers() -> Dict[str, Dict[str, Any]]:
    """Return provider presets from configs/providers.yaml."""
    if not PROVIDERS_PATH.exists():
        return {}
    raw = yaml.safe_load(PROVIDERS_PATH.read_text(encoding="utf-8")) or {}
    return dict(raw.get("providers") or {})


def resolve_fallback_endpoints(llm_cfg: Dict[str, Any], *, tier: str = "default") -> list[Dict[str, str]]:
    """Resolve configured fallback provider names into ready-to-call endpoint dicts."""
    names = llm_cfg.get("fallback_providers") or []
    if isinstance(names, str):
        names = [p.strip() for p in names.split(",") if p.strip()]
    if not names:
        return []
    presets = list_providers()
    active_prov = str(llm_cfg.get("provider") or "").strip().lower()
    t = str(tier or "default").strip().lower()
    endpoints: list[Dict[str, str]] = []
    seen: set[str] = set()
    for raw_name in names:
        pname = str(raw_name or "").strip().lower()
        if not pname or pname == active_prov or pname in seen:
            continue
        preset = presets.get(pname)
        if not isinstance(preset, dict):
            continue
        base_url = str(preset.get("base_url") or "").strip()
        if not base_url:
            continue
        key_env = str(preset.get("api_key_env") or "").strip()
        api_key = os.environ.get(key_env, "") if key_env else ""
        # Require a key for cloud providers; local ollama works without a key.
        if not api_key and pname != "ollama":
            continue
        if t == "reasoning":
            model = str(preset.get("reasoning_model") or preset.get("model") or "").strip()
        elif t == "fast":
            model = str(preset.get("fast_model") or preset.get("model") or "").strip()
        else:
            model = str(preset.get("model") or "").strip()
        if not model:
            continue
        seen.add(pname)
        endpoints.append({
            "provider": pname,
            "base_url": base_url,
            "api_key": api_key,
            "model": model,
        })
    return endpoints


def mask_secret(secret: str) -> str:
    s = str(secret or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}…{s[-4:]}"


def masked_llm_settings() -> Dict[str, Any]:
    """Return active LLM settings with API key strictly masked (safe for Web UI / JSON API)."""
    from .agent.llm import detect_model_profile

    cfg = load_config()
    llm = dict(cfg.get("llm") or {})
    raw_key = str(llm.pop("api_key", "") or "")
    profile = detect_model_profile(
        str(llm.get("model") or ""),
        str(llm.get("base_url") or ""),
        str(llm.get("provider") or ""),
    )
    return {
        **llm,
        "key_present": bool(raw_key),
        "key_masked": mask_secret(raw_key),
        "profile": profile["family"],
        "is_deepseek": bool(profile["is_deepseek"]),
        "is_reasoning": bool(profile["is_reasoning"]),
    }


def save_llm_settings(
    updates: Dict[str, Any],
    *,
    config_path: Path | None = None,
    env_path: Path | None = None,
) -> Dict[str, Any]:
    """Persist non-secret LLM preferences to platform.yaml and optional API key to gitignored .env."""
    target_cfg = Path(config_path or CONFIG_PATH)
    raw: Dict[str, Any] = {}
    if target_cfg.exists():
        raw = yaml.safe_load(target_cfg.read_text(encoding="utf-8")) or {}
    llm_sec = dict(raw.get("llm") or {})

    allowed_str = ("provider", "base_url", "model", "fast_model", "reasoning_model", "api_key_env")
    for k in allowed_str:
        if k in updates and updates[k] is not None:
            val = str(updates[k]).strip()
            if val or k == "provider":
                llm_sec[k] = val
    for k in ("max_tokens", "reasoning_max_tokens", "max_tool_rounds", "timeout", "context_budget_chars"):
        if k in updates and updates[k] not in (None, ""):
            llm_sec[k] = max(1, int(updates[k]))
    if "fallback_providers" in updates and updates["fallback_providers"] is not None:
        raw_fb = updates["fallback_providers"]
        if isinstance(raw_fb, str):
            llm_sec["fallback_providers"] = [p.strip() for p in raw_fb.split(",") if p.strip()]
        elif isinstance(raw_fb, list):
            llm_sec["fallback_providers"] = [str(p).strip() for p in raw_fb if str(p).strip()]
    if "temperature" in updates and updates["temperature"] not in (None, ""):
        llm_sec["temperature"] = max(0.0, min(2.0, float(updates["temperature"])))
    for k in ("dynamic_tool_routing", "stream", "hybrid_deepseek"):
        if k in updates and updates[k] is not None:
            v = updates[k]
            llm_sec[k] = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")

    # Never store raw API key in platform.yaml
    llm_sec.pop("api_key", None)
    raw["llm"] = llm_sec
    target_cfg.parent.mkdir(parents=True, exist_ok=True)
    target_cfg.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")

    # Also update active process env overrides only for explicitly changed values when env vars shadow platform.yaml
    env_map = {
        "provider": "SYMAGENT_LLM_PROVIDER",
        "base_url": "SYMAGENT_LLM_BASE_URL",
        "model": "SYMAGENT_LLM_MODEL",
        "fast_model": "SYMAGENT_LLM_FAST_MODEL",
        "reasoning_model": "SYMAGENT_LLM_REASONING_MODEL",
    }
    for k, ek in env_map.items():
        if k in updates and updates[k] is not None and ek in os.environ:
            os.environ[ek] = str(updates[k]).strip()

    new_key = str(updates.get("api_key") or "").strip()
    if new_key:
        providers = list_providers()
        prov = str(llm_sec.get("provider") or "").strip()
        key_env = str(
            llm_sec.get("api_key_env")
            or (providers.get(prov) or {}).get("api_key_env")
            or "DEEPSEEK_API_KEY"
        ).strip()
        if not key_env.replace("_", "").isalnum():
            raise ValueError(f"invalid api_key_env: {key_env}")
        os.environ[key_env] = new_key
        t_env = Path(env_path or ENV_PATH)
        lines = t_env.read_text(encoding="utf-8").splitlines() if t_env.exists() else []
        replaced = False
        out_lines = []
        for ln in lines:
            if ln.strip().startswith(f"{key_env}="):
                out_lines.append(f"{key_env}={new_key}")
                replaced = True
            else:
                out_lines.append(ln)
        if not replaced:
            out_lines.append(f"{key_env}={new_key}")
        t_env.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    return masked_llm_settings()
