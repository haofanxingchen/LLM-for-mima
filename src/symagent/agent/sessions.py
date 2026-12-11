"""Persistent, resumable LLM agent sessions.

The immutable event log remains in ``events``; this layer stores the actual
OpenAI-compatible message trace so a research session can be inspected or
continued after a budget stop/crash.  No API keys or hidden game keys are stored
here.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional

from ..db import jdump, jload, query, query_one, utcnow


def create(conn: sqlite3.Connection, goal: str, provider: Optional[str] = None,
           model: Optional[str] = None) -> int:
    cur = conn.execute(
        "INSERT INTO agent_sessions (goal,status,provider,model,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?)",
        (str(goal), "running", provider, model, utcnow(), utcnow()),
    )
    conn.commit()
    return int(cur.lastrowid)


def save(conn: sqlite3.Connection, session_id: int, messages: List[Dict[str, Any]],
         tokens: int = 0, tool_calls: int = 0, status: str = "running",
         summary: Optional[str] = None, finish: bool = False) -> None:
    conn.execute(
        "UPDATE agent_sessions SET messages_json=?, tokens=?, tool_calls=?, status=?, "
        "summary=COALESCE(?, summary), updated_at=?, finished_at=? WHERE id=?",
        (
            json.dumps(messages, ensure_ascii=False)[:2_000_000],
            int(tokens), int(tool_calls), status, summary, utcnow(),
            utcnow() if finish else None, int(session_id),
        ),
    )
    conn.commit()


def get(conn: sqlite3.Connection, session_id: Any) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM agent_sessions WHERE id=?", (int(session_id),))
    if not row:
        return None
    item = dict(row)
    item["messages"] = jload(item.pop("messages_json", None), []) or []
    return item


def messages(conn: sqlite3.Connection, session_id: Any) -> List[Dict[str, Any]]:
    row = get(conn, session_id)
    return row.get("messages", []) if row else []


def list_sessions(conn: sqlite3.Connection, limit: int = 30,
                  status: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = (
        "SELECT id,goal,status,provider,model,summary,tokens,tool_calls,"
        "created_at,updated_at,finished_at FROM agent_sessions"
    )
    params: list = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [dict(r) for r in query(conn, sql, params)]


def mark(conn: sqlite3.Connection, session_id: int, status: str,
         summary: Optional[str] = None) -> None:
    conn.execute(
        "UPDATE agent_sessions SET status=?, summary=COALESCE(?, summary), "
        "updated_at=?, finished_at=? WHERE id=?",
        (status, summary, utcnow(), utcnow(), int(session_id)),
    )
    conn.commit()
