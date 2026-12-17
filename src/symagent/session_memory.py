"""Session archive + deterministic long-term memory extraction.

Inspired by OpenViking's `session.commit`: archive messages into a numbered
history folder, generate a structured summary, extract valuable research
memories (actions/results/decisions) into ``research_memory``, and write an
auditable ``memory_diff.json`` + ``.done`` marker.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from .db import jdump, jload, query, query_one, utcnow


def _db_dir(conn: sqlite3.Connection) -> Path:
    row = query_one(conn, "PRAGMA database_list")
    file = row["file"] if row and row["file"] else ""
    return Path(file).resolve().parent if file else Path.cwd()


def _infer_cipher_method(conn: sqlite3.Connection, text: str) -> tuple[Optional[str], Optional[str]]:
    low = (text or "").lower()
    cipher = None
    for row in query(conn, "SELECT slug FROM ciphers ORDER BY length(slug) DESC"):
        slug = str(row["slug"]).lower()
        if slug and slug in low:
            cipher = slug
            break
    method = None
    for candidate in (
        "impossible-differential", "differential-linear", "linear-hull",
        "differential-hull", "linear", "differential", "integral", "hash-differential",
        "message-modification", "key-recovery", "boomerang",
    ):
        if candidate in low:
            method = candidate
            break
    return cipher, method


def _tool_call_name(message: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
    calls = message.get("tool_calls") or []
    if not calls:
        return "", {}
    fn = (calls[0] or {}).get("function") or {}
    raw = fn.get("arguments") or "{}"
    try:
        args = json.loads(raw) if isinstance(raw, str) else dict(raw)
    except Exception:
        args = {}
    return str(fn.get("name") or ""), args


def summarize_messages(messages: List[Dict[str, Any]]) -> Dict[str, Any]:
    user_msgs = [str(m.get("content") or "") for m in messages if m.get("role") == "user"]
    assistant_msgs = [str(m.get("content") or "") for m in messages if m.get("role") == "assistant"]
    goal = next((m.strip() for m in user_msgs if m.strip()), "")
    tool_events: List[Dict[str, Any]] = []
    finish_summary = ""
    pending_tools = {}
    for msg in messages:
        if msg.get("role") == "assistant":
            for tc in msg.get("tool_calls") or []:
                fn = (tc or {}).get("function") or {}
                name = str(fn.get("name") or "")
                raw = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw) if isinstance(raw, str) else dict(raw)
                except Exception:
                    args = {}
                pending_tools[tc.get("id") or name] = (name, args)
        elif msg.get("role") == "tool":
            name, args = pending_tools.get(msg.get("tool_call_id") or "", ("tool", {}))
            content = str(msg.get("content") or "")
            try:
                payload = json.loads(content)
            except Exception:
                payload = None
            tool_events.append({"name": name, "args": args, "result": payload, "raw": content[:500]})
            if name == "finish" and isinstance(payload, dict):
                finish_summary = str((payload.get("result") or {}).get("summary") or payload.get("summary") or "")
    if not finish_summary and assistant_msgs:
        finish_summary = assistant_msgs[-1].strip()
    one_line = f"{goal[:100] or '(no goal)'} | {finish_summary[:140] or 'in progress'}"
    return {
        "goal": goal,
        "one_line": one_line,
        "finish_summary": finish_summary,
        "tool_events": tool_events,
        "tool_names": [e["name"] for e in tool_events],
        "assistant_notes": assistant_msgs[-5:],
    }


def extract_memories(conn: sqlite3.Connection, session_id: int,
                     row: Dict[str, Any], messages: List[Dict[str, Any]],
                     summary: Dict[str, Any]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return candidate research_memory rows and extraction decisions."""
    candidates: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    goal = summary.get("goal") or ""
    base_text = " ".join([goal, summary.get("finish_summary") or ""])
    cipher, method = _infer_cipher_method(conn, base_text)
    role = row.get("role") or "researcher"
    iso = row.get("isolation_mode") or "standard"
    now = utcnow()

    def add(kind: str, title: str, body: str, source_id: str, confidence: float = 0.5) -> None:
        if not body.strip():
            return
        c, m = _infer_cipher_method(conn, f"{title} {body}")
        candidates.append({
            "kind": kind,
            "cipher_slug": c or cipher,
            "method": m or method,
            "title": title[:200],
            "body": body.strip()[:4000],
            "status": "active",
            "confidence": float(confidence),
            "source_kind": "agent_session",
            "source_id": source_id,
            "tags": json.dumps([role, iso, "session_commit"], ensure_ascii=False),
            "created_at": now, "updated_at": now,
        })

    if summary.get("finish_summary"):
        add("result", f"Agent session #{session_id} outcome",
            summary["finish_summary"], f"session:{session_id}:finish:{row.get('finished_at') or 'open'}",
            confidence=0.6)
    for idx, event in enumerate(summary.get("tool_events") or []):
        name = event.get("name")
        payload = event.get("result")
        args = event.get("args") or {}
        if name == "run_experiment" and isinstance(payload, dict):
            data = payload.get("result") or {}
            exp_id = data.get("id")
            if exp_id is not None:
                best = data.get("best_result") or {}
                body = (f"cipher={args.get('cipher')} method={args.get('method')} "
                        f"status={data.get('status')} rounds={best.get('rounds')} "
                        f"probability_log2={best.get('probability_log2')}")
                add("result", f"Agent session #{session_id} experiment #{exp_id}",
                    body, f"session:{session_id}:experiment:{exp_id}", confidence=0.7)
        elif name == "verify_oracle" and isinstance(payload, dict):
            data = payload.get("result") or {}
            if data.get("status") == "passed":
                add("result", f"Agent session #{session_id} oracle receipt {data.get('challenge_id')}",
                    json.dumps({k: data.get(k) for k in ("challenge_id", "receipt_id", "receipt_hash", "oracle_sha256")},
                               ensure_ascii=False),
                    f"session:{session_id}:oracle:{data.get('receipt_id')}", confidence=0.8)
        elif name == "submit_review" and isinstance(payload, dict):
            data = payload.get("result") or {}
            if data.get("status") == "approved":
                add("decision", f"Agent session #{session_id} independent review {data.get('challenge_id')}",
                    f"review_id={data.get('review_id')} witness_hash={data.get('witness_hash')}",
                    f"session:{session_id}:review:{data.get('review_id')}", confidence=0.8)
        elif name in ("run_python", "submit_compute_job", "get_compute_job") and isinstance(payload, dict):
            result = payload.get("result") or {}
            if isinstance(result, dict) and (payload.get("ok") is False or result.get("status") in ("failed", "timeout", "error")):
                add("lesson", f"Agent session #{session_id} compute failure",
                    f"tool={name} error={str(result.get('error') or result.get('stderr') or '')[:800]}",
                    f"session:{session_id}:failure:{idx}", confidence=0.4)
    # Existing rows are skipped (append-only dedupe by source id).
    for cand in candidates:
        exists = query_one(
            conn,
            "SELECT id FROM research_memory WHERE kind=? AND source_kind=? AND source_id=?",
            (cand["kind"], cand["source_kind"], cand["source_id"]),
        )
        if exists:
            skipped.append({"kind": cand["kind"], "title": cand["title"],
                            "reason_code": "already_extracted", "source_id": cand["source_id"]})
    return candidates, skipped


def commit_session(
    conn: sqlite3.Connection,
    session_id: int,
    *,
    keep_last: int = 0,
    archive_root: Optional[Path | str] = None,
    reason: str = "manual",
) -> Dict[str, Any]:
    row = query_one(conn, "SELECT * FROM agent_sessions WHERE id=?", (int(session_id),))
    if not row:
        return {"ok": False, "error": f"agent session not found: {session_id}"}
    record = dict(row)
    messages = jload(record.get("messages_json"), []) or []
    if not messages:
        return {"ok": True, "status": "skipped", "session_id": int(session_id),
                "message": "session has no messages to archive"}
    summary = summarize_messages(messages)
    base = Path(archive_root) if archive_root else (
        _db_dir(conn) / "sessions" / f"session-{int(session_id)}"
    )
    base.mkdir(parents=True, exist_ok=True)
    existing = sorted(p for p in base.iterdir() if p.is_dir() and re.fullmatch(r"archive_\d+", p.name))
    archive_no = len(existing) + 1
    archive_dir = base / f"archive_{archive_no:03d}"
    archive_dir.mkdir(parents=True, exist_ok=True)

    keep = max(0, int(keep_last or 0))
    archived = messages[:-keep] if keep and keep < len(messages) else (list(messages) if keep == 0 else [])
    retained = messages[-keep:] if keep else []
    with (archive_dir / "messages.jsonl").open("w", encoding="utf-8") as handle:
        for msg in archived:
            handle.write(json.dumps(msg, ensure_ascii=False) + "\n")
    overview = [
        "# Session Summary",
        "",
        f"- session_id: {session_id}",
        f"- role: {record.get('role') or 'researcher'} | isolation: {record.get('isolation_mode') or 'standard'}",
        f"- tokens: {record.get('tokens')} | tool_calls: {record.get('tool_calls')} | status: {record.get('status')}",
        f"- archive: archive_{archive_no:03d} ({len(archived)} messages; retained {len(retained)})",
        f"- reason: {reason}",
        "",
        "## One-line overview",
        summary["one_line"],
        "",
        "## Primary request / goal",
        summary["goal"][:3000] or "(none)",
        "",
        "## Tool steps",
    ]
    for event in summary.get("tool_events") or []:
        overview.append(f"- {event['name']}")
    if not summary.get("tool_events"):
        overview.append("- (none)")
    overview.extend(["", "## Outcome / summary", summary.get("finish_summary") or "(no final summary)"])
    (archive_dir / "overview.md").write_text("\n".join(overview) + "\n", encoding="utf-8")
    (archive_dir / "abstract.md").write_text(summary["one_line"][:256], encoding="utf-8")

    candidates, skipped = extract_memories(conn, int(session_id), record, archived, summary)
    adds: List[Dict[str, Any]] = []
    for cand in candidates:
        if any(s["source_id"] == cand["source_id"] for s in skipped):
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO research_memory "
            "(kind,cipher_slug,method,title,body,status,confidence,source_kind,source_id,tags,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                cand["kind"], cand["cipher_slug"], cand["method"], cand["title"], cand["body"],
                cand["status"], cand["confidence"], cand["source_kind"], cand["source_id"],
                cand["tags"], cand["created_at"], cand["updated_at"],
            ),
        )
        if cur.rowcount:
            adds.append({
                "id": int(cur.lastrowid), "kind": cand["kind"], "title": cand["title"],
                "source_id": cand["source_id"], "after": cand["body"],
            })
        else:
            skipped.append({"kind": cand["kind"], "title": cand["title"],
                            "reason_code": "already_extracted", "source_id": cand["source_id"]})
    conn.commit()
    memory_diff = {
        "archive_uri": str(archive_dir),
        "session_id": int(session_id),
        "extracted_at": utcnow(),
        "operations": {"adds": adds, "updates": [], "deletes": []},
        "skipped_operations": skipped,
        "summary": {
            "total_adds": len(adds), "total_updates": 0, "total_deletes": 0,
            "total_skipped": len(skipped),
        },
    }
    (archive_dir / "memory_diff.json").write_text(
        json.dumps(memory_diff, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    (archive_dir / "meta.json").write_text(json.dumps({
        "session_id": int(session_id),
        "archive_no": archive_no,
        "archived_messages": len(archived),
        "retained_messages": len(retained),
        "reason": reason,
        "created_at": utcnow(),
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    (archive_dir / ".done").write_text("done\n", encoding="utf-8")
    return {
        "ok": True,
        "status": "completed",
        "session_id": int(session_id),
        "archive_dir": str(archive_dir),
        "archive_no": archive_no,
        "archived_messages": len(archived),
        "retained_messages": len(retained),
        "summary": summary["one_line"],
        "memory_diff": memory_diff,
    }
