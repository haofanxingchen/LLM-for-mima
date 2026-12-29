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
           model: Optional[str] = None, role: Optional[str] = None,
           team_run_id: Optional[int] = None, isolation: Optional[str] = None) -> int:
    cur = conn.execute(
        "INSERT INTO agent_sessions (goal,status,provider,model,role,team_run_id,isolation,"
        "created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (str(goal), "running", provider, model, role, team_run_id, isolation, utcnow(), utcnow()),
    )
    conn.commit()
    return int(cur.lastrowid)


def _size(messages: List[Dict[str, Any]]) -> int:
    return len(json.dumps(messages, ensure_ascii=False))


def _compact_tool_digest(raw_content: str) -> str:
    """Extract a compact fact-preserving digest from bulky JSON tool output so
    key cryptanalytic metrics (rounds, prob, verified, ok, error) survive compaction."""
    orig_len = len(raw_content)
    try:
        obj = json.loads(raw_content)
    except Exception:
        return f"[compacted tool result: original {orig_len} chars; head={raw_content[:120]!r}]"
    if not isinstance(obj, dict):
        return f"[compacted tool result: original {orig_len} chars]"
    keep_keys = (
        "ok", "verified", "all_verified", "status", "solver_status", "cipher", "cipher_name",
        "method", "rounds", "probability_log2", "correlation_log2", "active_sboxes",
        "data_log2", "time_total_log2", "valid_attack", "error", "count", "summary",
    )
    digest: Dict[str, Any] = {"_note": "[compacted tool result]", "_compacted": True, "_orig_chars": orig_len}
    for k in keep_keys:
        if k in obj and obj[k] is not None:
            v = obj[k]
            digest[k] = v[:140] if isinstance(v, str) else v
    nested = obj.get("result")
    if isinstance(nested, dict):
        for k in keep_keys:
            if k in nested and nested[k] is not None and k not in digest:
                v = nested[k]
                digest[k] = v[:140] if isinstance(v, str) else v
    return json.dumps(digest, ensure_ascii=False)


def compact_messages(messages: List[Dict[str, Any]], max_chars: int = 500_000,
                     keep_last: int = 8) -> tuple:
    """Drop bulky historical tool outputs while preserving:
    1. System prompt (`messages[0]`) and initial user goal (`messages[1]`) verbatim
       for DeepSeek KV prefix cache stability;
    2. Fact-preserving JSON digests of compacted middle tool outputs;
    3. Valid assistant/tool pairing and DeepSeek reasoning_content turn boundaries."""
    before = _size(messages)
    if before <= max_chars or len(messages) <= keep_last + 2:
        return messages, False
    prefix: List[Dict[str, Any]] = []
    idx_start = 0
    if messages and messages[0].get("role") == "system":
        prefix.append(messages[0])
        idx_start = 1
    # Pin the first user goal message verbatim so KV prefix cache stays intact!
    if idx_start < len(messages) and messages[idx_start].get("role") == "user":
        prefix.append(messages[idx_start])
        idx_start += 1
    body = list(messages[idx_start:])
    if len(body) <= keep_last:
        return messages, False
    cut = max(0, len(body) - keep_last)
    # Never slice right between an assistant(tool_calls) and its matching tool responses.
    if 0 < cut < len(body) and body[cut].get("role") == "tool":
        run_start = cut
        while run_start > 0 and body[run_start - 1].get("role") == "tool":
            run_start -= 1
        if (
            run_start > 0
            and body[run_start - 1].get("role") == "assistant"
            and body[run_start - 1].get("tool_calls")
        ):
            cut = run_start - 1
    old, tail = body[:cut], body[cut:]
    last_user_in_tail = -1
    for i, m in enumerate(tail):
        if m.get("role") == "user":
            last_user_in_tail = i
    compacted: List[Dict[str, Any]] = []
    for message in old:
        item = dict(message)
        item.pop("reasoning_content", None)
        if item.get("role") == "tool":
            content = str(item.get("content") or "")
            item["content"] = _compact_tool_digest(content)
        elif item.get("role") == "assistant":
            content = str(item.get("content") or "")
            item["content"] = content[:400]
            # Keep tool_calls so the assistant/tool message pairing remains
            # valid for the OpenAI/DeepSeek-compatible API.
        compacted.append(item)
    cleaned_tail: List[Dict[str, Any]] = []
    for idx, message in enumerate(tail):
        item = dict(message)
        if item.get("role") == "assistant" and last_user_in_tail >= 0 and idx < last_user_in_tail:
            item.pop("reasoning_content", None)
        cleaned_tail.append(item)
    out = prefix + compacted + cleaned_tail
    return out, True


def save(conn: sqlite3.Connection, session_id: int, messages: List[Dict[str, Any]],
         tokens: int = 0, tool_calls: int = 0, status: str = "running",
         summary: Optional[str] = None, finish: bool = False) -> None:
    compacted, _ = compact_messages(messages)
    conn.execute(
        "UPDATE agent_sessions SET messages_json=?, tokens=?, tool_calls=?, status=?, "
        "summary=COALESCE(?, summary), updated_at=?, finished_at=? WHERE id=?",
        (
            json.dumps(compacted, ensure_ascii=False)[:2_000_000],
            int(tokens), int(tool_calls), status, summary, utcnow(),
            utcnow() if finish else None, int(session_id),
        ),
    )
    conn.commit()


def compact(conn: sqlite3.Connection, session_id: int,
            max_chars: int = 500_000) -> Dict[str, Any]:
    row = query_one(conn, "SELECT messages_json FROM agent_sessions WHERE id=?",
                    (int(session_id),))
    if not row:
        raise ValueError(f"agent session not found: {session_id}")
    messages = jload(row["messages_json"], []) or []
    before = _size(messages)
    compacted, changed = compact_messages(messages, max_chars=max_chars)
    after = _size(compacted)
    if changed:
        conn.execute(
            "UPDATE agent_sessions SET messages_json=?, updated_at=? WHERE id=?",
            (json.dumps(compacted, ensure_ascii=False)[:2_000_000], utcnow(), int(session_id)),
        )
        conn.commit()
    return {"session_id": int(session_id), "before_chars": before, "after_chars": after,
            "compacted": changed, "messages": len(compacted)}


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
                  status: Optional[str] = None, role: Optional[str] = None,
                  team_run_id: Optional[int] = None) -> List[Dict[str, Any]]:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(agent_sessions)")}
    extra = ""
    if "role" in cols:
        extra = ",role,team_run_id,isolation"
    sql = (
        "SELECT id,goal,status,provider,model,summary,tokens,tool_calls,"
        f"created_at,updated_at,finished_at{extra} FROM agent_sessions WHERE 1=1"
    )
    params: list = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if role and "role" in cols:
        sql += " AND role=?"
        params.append(role)
    if team_run_id is not None and "team_run_id" in cols:
        sql += " AND team_run_id=?"
        params.append(int(team_run_id))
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
