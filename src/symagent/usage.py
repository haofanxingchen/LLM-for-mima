"""Token-usage tracking for LLM calls."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional

from .db import jdump, query


def record_usage(conn: sqlite3.Connection, provider: Optional[str], model: Optional[str],
                 purpose: str, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    usage = data.get("usage") or {}
    prompt = int(usage.get("prompt_tokens") or 0)
    completion = int(usage.get("completion_tokens") or 0)
    total = int(usage.get("total_tokens") or (prompt + completion))
    if total <= 0:
        return None
    cur = conn.execute(
        "INSERT INTO llm_usage (provider,model,purpose,prompt_tokens,completion_tokens,total_tokens) "
        "VALUES (?,?,?,?,?,?)",
        (provider, model, purpose, prompt, completion, total),
    )
    conn.commit()
    return {
        "id": cur.lastrowid,
        "provider": provider,
        "model": model,
        "purpose": purpose,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
    }


def summary(conn: sqlite3.Connection, since: Optional[str] = None) -> Dict[str, Any]:
    where = " WHERE created_at>=?" if since else ""
    params = [since] if since else []
    rows = query(
        conn,
        "SELECT provider,model,purpose,COUNT(*) AS calls,"
        "SUM(prompt_tokens) AS prompt_tokens,SUM(completion_tokens) AS completion_tokens,"
        f"SUM(total_tokens) AS total_tokens FROM llm_usage{where} "
        "GROUP BY provider,model,purpose ORDER BY total_tokens DESC",
        params,
    )
    totals = query(
        conn,
        f"SELECT COUNT(*) AS calls,COALESCE(SUM(prompt_tokens),0) AS prompt_tokens,"
        f"COALESCE(SUM(completion_tokens),0) AS completion_tokens,"
        f"COALESCE(SUM(total_tokens),0) AS total_tokens FROM llm_usage{where}",
        params,
    )[0]
    return {"totals": dict(totals), "groups": [dict(r) for r in rows]}


def list_usage(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    return [dict(r) for r in query(conn, "SELECT * FROM llm_usage ORDER BY id DESC LIMIT ?", (limit,))]
