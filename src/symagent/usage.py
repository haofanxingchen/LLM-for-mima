"""Token-usage, DeepSeek KV prefix-cache hit rate, reasoning token & cost tracking."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from .db import query

# Reference API pricing in USD per 1M tokens: (input_miss, input_cache_hit, output)
# DeepSeek V3.2 / R1 official unified cache-aware pricing (10x discount on cache hits).
MODEL_PRICING_PER_M: Dict[str, Tuple[float, float, float]] = {
    "deepseek-chat": (0.28, 0.028, 0.42),
    "deepseek-reasoner": (0.28, 0.028, 0.42),
    "gpt-4o-mini": (0.15, 0.075, 0.60),
    "gpt-4.1-mini": (0.40, 0.10, 1.60),
    "o3-mini": (1.10, 0.55, 4.40),
    "qwen-plus": (0.40, 0.08, 1.20),
}


def _ensure_usage_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(llm_usage)")}
    for name, ddl in (
        ("cache_hit_tokens", "INTEGER DEFAULT 0"),
        ("cache_miss_tokens", "INTEGER DEFAULT 0"),
        ("reasoning_tokens", "INTEGER DEFAULT 0"),
        ("estimated_cost_usd", "REAL DEFAULT 0.0"),
    ):
        if name not in cols:
            conn.execute(f"ALTER TABLE llm_usage ADD COLUMN {name} {ddl}")


def extract_usage_metrics(data: Dict[str, Any]) -> Dict[str, int]:
    """Extract standard + DeepSeek/OpenAI cache-hit and reasoning token counts."""
    usage = data.get("usage") or {}
    prompt = int(usage.get("prompt_tokens") or 0)
    completion = int(usage.get("completion_tokens") or 0)
    total = int(usage.get("total_tokens") or (prompt + completion))

    prompt_details = usage.get("prompt_tokens_details") or {}
    cache_hit = int(
        usage.get("prompt_cache_hit_tokens")
        or prompt_details.get("cached_tokens")
        or 0
    )
    if "prompt_cache_miss_tokens" in usage and usage.get("prompt_cache_miss_tokens") is not None:
        cache_miss = int(usage.get("prompt_cache_miss_tokens") or 0)
    else:
        cache_miss = max(0, prompt - cache_hit)

    comp_details = usage.get("completion_tokens_details") or {}
    reasoning = int(
        comp_details.get("reasoning_tokens")
        or usage.get("reasoning_tokens")
        or 0
    )
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
        "cache_hit_tokens": cache_hit,
        "cache_miss_tokens": cache_miss,
        "reasoning_tokens": reasoning,
    }


def estimate_cost_usd(
    provider: Optional[str],
    model: Optional[str],
    *,
    prompt_tokens: int,
    completion_tokens: int,
    cache_hit_tokens: int = 0,
    cache_miss_tokens: Optional[int] = None,
) -> float:
    mod = (model or "").strip().lower()
    prov = (provider or "").strip().lower()
    rates = MODEL_PRICING_PER_M.get(mod)
    if rates is None:
        if "deepseek" in mod or "deepseek" in prov:
            rates = MODEL_PRICING_PER_M["deepseek-chat"]
        elif "gpt-4o-mini" in mod:
            rates = MODEL_PRICING_PER_M["gpt-4o-mini"]
        elif "qwen" in mod or "qwen" in prov:
            rates = MODEL_PRICING_PER_M["qwen-plus"]
        else:
            rates = (0.30, 0.03, 0.60)
    miss_rate, hit_rate, out_rate = rates
    miss = cache_miss_tokens if cache_miss_tokens is not None else max(0, prompt_tokens - cache_hit_tokens)
    cost = (miss * miss_rate + cache_hit_tokens * hit_rate + completion_tokens * out_rate) / 1_000_000.0
    return round(cost, 6)


def record_usage(
    conn: sqlite3.Connection,
    provider: Optional[str],
    model: Optional[str],
    purpose: str,
    data: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    _ensure_usage_columns(conn)
    m = extract_usage_metrics(data)
    if m["total_tokens"] <= 0:
        return None
    cost = estimate_cost_usd(
        provider,
        model,
        prompt_tokens=m["prompt_tokens"],
        completion_tokens=m["completion_tokens"],
        cache_hit_tokens=m["cache_hit_tokens"],
        cache_miss_tokens=m["cache_miss_tokens"],
    )
    cur = conn.execute(
        "INSERT INTO llm_usage "
        "(provider,model,purpose,prompt_tokens,completion_tokens,total_tokens,"
        "cache_hit_tokens,cache_miss_tokens,reasoning_tokens,estimated_cost_usd) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            provider,
            model,
            purpose,
            m["prompt_tokens"],
            m["completion_tokens"],
            m["total_tokens"],
            m["cache_hit_tokens"],
            m["cache_miss_tokens"],
            m["reasoning_tokens"],
            cost,
        ),
    )
    conn.commit()
    return {
        "id": cur.lastrowid,
        "provider": provider,
        "model": model,
        "purpose": purpose,
        **m,
        "estimated_cost_usd": cost,
    }


def summary(conn: sqlite3.Connection, since: Optional[str] = None) -> Dict[str, Any]:
    _ensure_usage_columns(conn)
    where = " WHERE created_at>=?" if since else ""
    params = [since] if since else []
    rows = query(
        conn,
        "SELECT provider,model,purpose,COUNT(*) AS calls,"
        "SUM(prompt_tokens) AS prompt_tokens,SUM(completion_tokens) AS completion_tokens,"
        "SUM(total_tokens) AS total_tokens,"
        "COALESCE(SUM(cache_hit_tokens),0) AS cache_hit_tokens,"
        "COALESCE(SUM(cache_miss_tokens),0) AS cache_miss_tokens,"
        "COALESCE(SUM(reasoning_tokens),0) AS reasoning_tokens,"
        "ROUND(COALESCE(SUM(estimated_cost_usd),0), 6) AS estimated_cost_usd "
        f"FROM llm_usage{where} "
        "GROUP BY provider,model,purpose ORDER BY total_tokens DESC",
        params,
    )
    totals_row = query(
        conn,
        f"SELECT COUNT(*) AS calls,COALESCE(SUM(prompt_tokens),0) AS prompt_tokens,"
        f"COALESCE(SUM(completion_tokens),0) AS completion_tokens,"
        f"COALESCE(SUM(total_tokens),0) AS total_tokens,"
        f"COALESCE(SUM(cache_hit_tokens),0) AS cache_hit_tokens,"
        f"COALESCE(SUM(cache_miss_tokens),0) AS cache_miss_tokens,"
        f"COALESCE(SUM(reasoning_tokens),0) AS reasoning_tokens,"
        f"ROUND(COALESCE(SUM(estimated_cost_usd),0), 6) AS estimated_cost_usd "
        f"FROM llm_usage{where}",
        params,
    )[0]
    totals = dict(totals_row)
    p_tok = int(totals.get("prompt_tokens") or 0)
    hit_tok = int(totals.get("cache_hit_tokens") or 0)
    totals["cache_hit_rate_pct"] = round(100.0 * hit_tok / p_tok, 1) if p_tok > 0 else 0.0
    # Savings estimate: cached tokens at 0.028/M vs uncached 0.28/M -> 0.252/M saved
    totals["estimated_cache_savings_usd"] = round(hit_tok * (0.28 - 0.028) / 1_000_000.0, 6)

    groups: List[Dict[str, Any]] = []
    for r in rows:
        g = dict(r)
        gp = int(g.get("prompt_tokens") or 0)
        gh = int(g.get("cache_hit_tokens") or 0)
        g["cache_hit_rate_pct"] = round(100.0 * gh / gp, 1) if gp > 0 else 0.0
        groups.append(g)

    return {"totals": totals, "groups": groups}


def list_usage(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    _ensure_usage_columns(conn)
    return [dict(r) for r in query(conn, "SELECT * FROM llm_usage ORDER BY id DESC LIMIT ?", (limit,))]


class BudgetExceededError(RuntimeError):
    """Raised when configured SYMAGENT_MAX_COST_USD or SYMAGENT_DAILY_BUDGET_USD guardrail is exceeded."""


def _parse_budget_env(var_name: str) -> Optional[float]:
    import os

    raw = (os.environ.get(var_name) or "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
        return val if val > 0 else None
    except ValueError:
        return None


def check_budget_status(
    conn: sqlite3.Connection,
    *,
    max_cost_usd: Optional[float] = None,
    daily_limit_usd: Optional[float] = None,
) -> Dict[str, Any]:
    """Evaluate cumulative & today's LLM spend against configured USD budget guardrails."""
    import datetime as dt

    _ensure_usage_columns(conn)
    total_cap = max_cost_usd if max_cost_usd is not None else _parse_budget_env("SYMAGENT_MAX_COST_USD")
    day_cap = daily_limit_usd if daily_limit_usd is not None else _parse_budget_env("SYMAGENT_DAILY_BUDGET_USD")

    total_spent = float(conn.execute("SELECT COALESCE(SUM(estimated_cost_usd), 0.0) FROM llm_usage").fetchone()[0] or 0.0)
    today_prefix = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    today_spent = float(
        conn.execute(
            "SELECT COALESCE(SUM(estimated_cost_usd), 0.0) FROM llm_usage WHERE created_at LIKE ?",
            (f"{today_prefix}%",),
        ).fetchone()[0]
        or 0.0
    )

    exceeded_reasons: List[str] = []
    if total_cap is not None and total_spent >= total_cap:
        exceeded_reasons.append(f"cumulative spend USD {total_spent:.4f} >= cap USD {total_cap:.4f}")
    if day_cap is not None and today_spent >= day_cap:
        exceeded_reasons.append(f"daily spend USD {today_spent:.4f} >= daily cap USD {day_cap:.4f}")

    return {
        "ok": len(exceeded_reasons) == 0,
        "exceeded": len(exceeded_reasons) > 0,
        "reasons": exceeded_reasons,
        "total_spent_usd": round(total_spent, 6),
        "today_spent_usd": round(today_spent, 6),
        "max_cost_usd": total_cap,
        "daily_limit_usd": day_cap,
        "remaining_total_usd": round(max(0.0, total_cap - total_spent), 6) if total_cap is not None else None,
        "remaining_daily_usd": round(max(0.0, day_cap - today_spent), 6) if day_cap is not None else None,
    }


def enforce_budget_guardrail(conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Enforce configured spend guardrails before firing an external LLM API request.

    Fast zero-cost no-op when neither `SYMAGENT_MAX_COST_USD` nor `SYMAGENT_DAILY_BUDGET_USD` is set.
    """
    total_cap = _parse_budget_env("SYMAGENT_MAX_COST_USD")
    day_cap = _parse_budget_env("SYMAGENT_DAILY_BUDGET_USD")
    if total_cap is None and day_cap is None:
        return {"ok": True, "exceeded": False, "guardrail_active": False}
    close_after = False
    if conn is None:
        from .db import init_db

        conn = init_db()
        close_after = True
    try:
        st = check_budget_status(conn, max_cost_usd=total_cap, daily_limit_usd=day_cap)
        if st["exceeded"]:
            raise BudgetExceededError("LLM budget guardrail triggered: " + "; ".join(st["reasons"]))
        st["guardrail_active"] = True
        return st
    finally:
        if close_after:
            conn.close()


def estimate_director_run_cost_usd(
    *,
    researchers: int = 5,
    rounds_per_researcher: int = 3,
    model: str = "deepseek-chat",
    cache_hit_rate: float = 0.65,
) -> Dict[str, Any]:
    """Transparent pre-flight cost estimate for a multi-researcher AI Director run (with DeepSeek KV cache savings)."""
    calls = max(1, int(researchers)) * max(1, int(rounds_per_researcher)) + 2
    prompt_per_call = 5200
    out_per_call = 900
    total_prompt = calls * prompt_per_call
    total_out = calls * out_per_call
    hit_tok = int(total_prompt * max(0.0, min(0.95, float(cache_hit_rate))))
    miss_tok = total_prompt - hit_tok
    est_cached = estimate_cost_usd(
        "deepseek" if "deepseek" in model.lower() else None,
        model,
        prompt_tokens=total_prompt,
        completion_tokens=total_out,
        cache_hit_tokens=hit_tok,
        cache_miss_tokens=miss_tok,
    )
    est_uncached = estimate_cost_usd(
        "deepseek" if "deepseek" in model.lower() else None,
        model,
        prompt_tokens=total_prompt,
        completion_tokens=total_out,
        cache_hit_tokens=0,
        cache_miss_tokens=total_prompt,
    )
    return {
        "model": model,
        "researchers": max(1, int(researchers)),
        "estimated_calls": calls,
        "estimated_prompt_tokens": total_prompt,
        "estimated_completion_tokens": total_out,
        "assumed_cache_hit_rate": round(cache_hit_rate * 100.0, 1),
        "estimated_cost_usd": round(est_cached, 5),
        "uncached_cost_usd": round(est_uncached, 5),
        "estimated_savings_usd": round(max(0.0, est_uncached - est_cached), 5),
    }
