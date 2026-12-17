"""Bounded checkpoints for resumable agent sessions."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Optional

from .db import jdump, jload, query, query_one, utcnow

MAX_CHECKPOINTS_PER_SESSION = 64


def save_checkpoint(conn: sqlite3.Connection, session_id: int, kind: str = "auto",
                    status: Optional[str] = None) -> Dict[str, Any]:
    row = query_one(conn, "SELECT * FROM agent_sessions WHERE id=?", (int(session_id),))
    if not row:
        raise ValueError(f"agent session not found: {session_id}")
    messages = jload(row["messages_json"], []) or []
    state = {
        "goal": row["goal"],
        "messages": messages,
        "tokens": int(row["tokens"] or 0),
        "tool_calls": int(row["tool_calls"] or 0),
        "summary": row["summary"],
        "role": row["role"] if "role" in row.keys() else "researcher",
        "isolation_mode": row["isolation_mode"] if "isolation_mode" in row.keys() else "standard",
        "workspace": row["workspace"] if "workspace" in row.keys() else None,
    }
    state_json = jdump(state)
    digest = hashlib.sha256(state_json.encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO agent_checkpoints (session_id,kind,status,state_json,message_count,tokens,tool_calls,digest,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            int(session_id), kind, status or row["status"], state_json[:2_000_000],
            len(messages), int(row["tokens"] or 0), int(row["tool_calls"] or 0),
            digest, utcnow(),
        ),
    )
    conn.commit()
    cid = int(cur.lastrowid)
    stale = query(
        conn,
        "SELECT id FROM agent_checkpoints WHERE session_id=? ORDER BY id DESC LIMIT -1 OFFSET ?",
        (int(session_id), MAX_CHECKPOINTS_PER_SESSION),
    )
    if stale:
        conn.executemany("DELETE FROM agent_checkpoints WHERE id=?", [(int(r["id"]),) for r in stale])
        conn.commit()
    return {
        "ok": True,
        "id": cid,
        "session_id": int(session_id),
        "kind": kind,
        "status": status or row["status"],
        "message_count": len(messages),
        "digest": digest,
    }


def _public_checkpoint(row: sqlite3.Row | Dict[str, Any], include_state: bool = False) -> Dict[str, Any]:
    item = dict(row)
    state = jload(item.pop("state_json", None), {}) or {}
    item["has_state"] = bool(state)
    item["message_count"] = int(item.get("message_count") or len(state.get("messages") or []))
    if include_state:
        item["state"] = state
    return item


def list_checkpoints(conn: sqlite3.Connection, session_id: Optional[int] = None,
                     limit: int = 20, include_state: bool = False) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM agent_checkpoints"
    params: list = []
    if session_id is not None:
        sql += " WHERE session_id=?"
        params.append(int(session_id))
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [_public_checkpoint(r, include_state=include_state) for r in query(conn, sql, params)]


def get_checkpoint(conn: sqlite3.Connection, checkpoint_id: int,
                   include_state: bool = True) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM agent_checkpoints WHERE id=?", (int(checkpoint_id),))
    return _public_checkpoint(row, include_state=include_state) if row else None


def restore_checkpoint(conn: sqlite3.Connection, checkpoint_id: int) -> Dict[str, Any]:
    cp = get_checkpoint(conn, checkpoint_id, include_state=True)
    if not cp:
        return {"ok": False, "error": "checkpoint not found"}
    state = cp["state"]
    sid = int(cp["session_id"])
    existing = query_one(conn, "SELECT id FROM agent_sessions WHERE id=?", (sid,))
    if not existing:
        return {"ok": False, "error": "session no longer exists"}
    conn.execute(
        "UPDATE agent_sessions SET messages_json=?, tokens=?, tool_calls=?, status=?, summary=?, "
        "updated_at=?, finished_at=NULL WHERE id=?",
        (
            json.dumps(state.get("messages") or [], ensure_ascii=False)[:2_000_000],
            int(state.get("tokens") or 0),
            int(state.get("tool_calls") or 0),
            cp.get("status") or "running",
            state.get("summary"),
            utcnow(),
            sid,
        ),
    )
    conn.commit()
    return {
        "ok": True,
        "checkpoint_id": int(cp["id"]),
        "session_id": sid,
        "status": cp.get("status"),
        "message_count": len(state.get("messages") or []),
        "tokens": int(state.get("tokens") or 0),
    }
