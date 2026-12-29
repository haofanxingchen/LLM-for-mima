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
