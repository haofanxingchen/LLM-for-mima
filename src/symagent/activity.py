"""Unified Cross-Module Research Activity Timeline & Saved User Bookmarks (Wave-26).

Aggregates recent user/platform research activity across AI Research Director runs,
Prior-Art Gate checks, Copilot runs, Experiments, and Watchlist items into one
chronological feed, and provides persistent SQLite bookmarks (`user_bookmarks`)
for starring favorite ciphers, research topics, and papers.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional

from .db import query, query_one, utcnow


def ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS user_bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            item_key TEXT NOT NULL,
            title TEXT NOT NULL,
            url TEXT NOT NULL,
            note TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(kind, item_key)
        );
        CREATE INDEX IF NOT EXISTS idx_bookmarks_created ON user_bookmarks(id DESC);
        """
    )
    conn.commit()


def list_bookmarks(conn: sqlite3.Connection, *, kind: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    ensure_tables(conn)
    lim = max(1, min(200, int(limit)))
    if kind:
        rows = query(
            conn,
            "SELECT * FROM user_bookmarks WHERE kind=? ORDER BY id DESC LIMIT ?",
            (str(kind).strip().lower(), lim),
        )
    else:
        rows = query(conn, "SELECT * FROM user_bookmarks ORDER BY id DESC LIMIT ?", (lim,))
    return [dict(r) for r in rows]


def add_bookmark(
    conn: sqlite3.Connection,
    *,
    kind: str,
    item_key: str,
    title: str,
    url: str,
    note: str = "",
) -> Dict[str, Any]:
    ensure_tables(conn)
    k = (kind or "topic").strip().lower()
    ik = (item_key or "").strip()
    if not ik:
        raise ValueError("item_key is required")
    existing = query_one(conn, "SELECT * FROM user_bookmarks WHERE kind=? AND item_key=?", (k, ik))
    if existing:
        out = dict(existing)
        out["already_existed"] = True
        return out
    cur = conn.execute(
        "INSERT INTO user_bookmarks (kind, item_key, title, url, note, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (k, ik, (title or ik).strip(), (url or "/").strip(), (note or "").strip(), utcnow()),
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM user_bookmarks WHERE id=?", (int(cur.lastrowid),))
    out = dict(row) if row else {}
    out["already_existed"] = False
    return out


def remove_bookmark(conn: sqlite3.Connection, bookmark_id: int) -> bool:
    ensure_tables(conn)
    cur = conn.execute("DELETE FROM user_bookmarks WHERE id=?", (int(bookmark_id),))
    conn.commit()
    return cur.rowcount > 0


def toggle_bookmark(
    conn: sqlite3.Connection,
    *,
    kind: str,
    item_key: str,
    title: str,
    url: str,
    note: str = "",
) -> Dict[str, Any]:
    ensure_tables(conn)
    k = (kind or "topic").strip().lower()
    ik = (item_key or "").strip()
    existing = query_one(conn, "SELECT * FROM user_bookmarks WHERE kind=? AND item_key=?", (k, ik))
    if existing:
        remove_bookmark(conn, int(existing["id"]))
        return {"ok": True, "starred": False, "id": int(existing["id"]), "kind": k, "item_key": ik}
    added = add_bookmark(conn, kind=k, item_key=ik, title=title, url=url, note=note)
    return {"ok": True, "starred": True, "item": added}


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return row is not None


def get_recent_activity(conn: sqlite3.Connection, *, limit: int = 12) -> List[Dict[str, Any]]:
    """Return a unified reverse-chronological timeline across Director, Prior-Art, Copilot, Experiments, and Watchlist."""
    items: List[Dict[str, Any]] = []

    if _table_exists(conn, "director_runs"):
        for r in query(
            conn,
            "SELECT id, slug, topic, status, engine_used, elapsed_seconds, created_at "
            "FROM director_runs ORDER BY id DESC LIMIT 6",
        ):
            items.append({
                "kind": "director",
                "icon": "🏛️",
                "label": "AI 科研团队",
                "title": f"#{r['id']} {str(r['topic'] or '')[:56]}",
                "meta": f"{r['engine_used']} · {r['elapsed_seconds'] or 0}s",
                "status": str(r["status"] or "completed"),
                "tone": "good" if r["status"] == "completed" else "warn",
                "url": "/director",
                "timestamp": str(r["created_at"] or ""),
            })

    if _table_exists(conn, "research_prior_art_checks"):
        for r in query(
            conn,
            "SELECT id, goal, verdict, overall_score, created_at "
            "FROM research_prior_art_checks ORDER BY id DESC LIMIT 5",
        ):
            v = str(r["verdict"] or "")
            items.append({
                "kind": "prior_art",
                "icon": "🧭",
                "label": "立项查重",
                "title": f"#{r['id']} {str(r['goal'] or '')[:56]}",
                "meta": f"{v} ({r['overall_score']}/100)",
                "status": v,
                "tone": "good" if v.startswith("GO") else "warn",
                "url": "/research-gate",
                "timestamp": str(r["created_at"] or ""),
            })

    if _table_exists(conn, "copilot_runs"):
        for r in query(
            conn,
            "SELECT id, prompt, status, engine_used, elapsed_seconds, created_at "
            "FROM copilot_runs ORDER BY id DESC LIMIT 5",
        ):
            items.append({
                "kind": "copilot",
                "icon": "✨",
                "label": "智能副驾",
                "title": f"#{r['id']} {str(r['prompt'] or '')[:56]}",
                "meta": f"{r['engine_used']} · {r['elapsed_seconds'] or 0}s",
                "status": str(r["status"] or "completed"),
                "tone": "good" if r["status"] == "completed" else "warn",
                "url": "/copilot",
                "timestamp": str(r["created_at"] or ""),
            })

    if _table_exists(conn, "experiments"):
        for r in query(
            conn,
            "SELECT id, slug, cipher_slug, method, status, started_at "
            "FROM experiments ORDER BY id DESC LIMIT 5",
        ):
            items.append({
                "kind": "experiment",
                "icon": "🧪",
                "label": "求解实验",
                "title": f"#{r['id']} {r['cipher_slug']} / {r['method']} ({r['slug']})",
                "meta": str(r["slug"] or ""),
                "status": str(r["status"] or ""),
                "tone": "good" if r["status"] == "completed" else "warn",
                "url": f"/experiments/{r['id']}",
                "timestamp": str(r["started_at"] or ""),
            })

    if _table_exists(conn, "research_watchlist"):
        for r in query(
            conn,
            "SELECT id, topic, last_new_count, COALESCE(last_checked_at, created_at) AS ts "
            "FROM research_watchlist ORDER BY id DESC LIMIT 4",
        ):
            nc = int(r["last_new_count"] or 0)
            items.append({
                "kind": "watchlist",
                "icon": "🔔",
                "label": "防撞车监控",
                "title": f"#{r['id']} {str(r['topic'] or '')[:56]}",
                "meta": f"{nc} 篇未收录新文献",
                "status": "alert" if nc > 0 else "clean",
                "tone": "warn" if nc > 0 else "good",
                "url": "/research-gate#watchlist-section",
                "timestamp": str(r["ts"] or ""),
            })

    items.sort(key=lambda x: x.get("timestamp") or "", reverse=True)
    return items[: max(1, min(50, int(limit)))]
