"""Automated Research Watchlist & Anti-Scoop Literature Monitor (Wave-22).

Lets researchers register active topics (e.g. ``Ascon differential-linear``,
``HCTR2 committing security``, ``Poseidon2 CICO``) once and let SymAgent
automatically check IACR ePrint, OpenAlex, Crossref, arXiv, and DBLP on demand
or via scheduled cron (``symagent watch check --auto-ingest-drafts``) so they
are immediately alerted whenever a new paper not yet in the local 1,050-paper
KB appears.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import prior_art
from .db import jdump, jload, query, query_one, utcnow


def ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS research_watchlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            topic TEXT NOT NULL,
            cipher_slug TEXT,
            method TEXT,
            since TEXT NOT NULL DEFAULT '2024-01-01',
            last_checked_at TEXT,
            last_online_status TEXT,
            last_hits_count INTEGER NOT NULL DEFAULT 0,
            last_new_count INTEGER NOT NULL DEFAULT 0,
            last_alerts_json TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_watchlist_created ON research_watchlist(id DESC);
        """
    )
    conn.commit()


def add_watch(
    conn: sqlite3.Connection,
    topic: str,
    *,
    cipher: Optional[str] = None,
    method: Optional[str] = None,
    since: str = "2024-01-01",
) -> Dict[str, Any]:
    ensure_tables(conn)
    clean = (topic or "").strip()
    if not clean:
        raise ValueError("topic is required")
    parsed = prior_art.parse_research_target(conn, clean, cipher=cipher, method=method)
    cslug = parsed.get("cipher_slug")
    meth = parsed.get("method")

    # Smart deduplication: avoid creating duplicate watch rows for the same topic or (cipher, method)
    existing = query_one(
        conn,
        "SELECT id FROM research_watchlist WHERE LOWER(TRIM(topic)) = LOWER(?)",
        (clean,),
    )
    if not existing and cslug and meth:
        existing = query_one(
            conn,
            "SELECT id FROM research_watchlist WHERE cipher_slug=? AND method=?",
            (cslug, meth),
        )
    if existing:
        item = get_watch(conn, int(existing["id"])) or {}
        item["already_existed"] = True
        return item

    now = utcnow()
    cur = conn.execute(
        "INSERT INTO research_watchlist (topic, cipher_slug, method, since, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (clean, cslug, meth, str(since or "2024-01-01"), now),
    )
    conn.commit()
    item = get_watch(conn, int(cur.lastrowid)) or {}
    item["already_existed"] = False
    return item


def get_watch(conn: sqlite3.Connection, watch_id: int) -> Optional[Dict[str, Any]]:
    ensure_tables(conn)
    row = query_one(conn, "SELECT * FROM research_watchlist WHERE id=?", (int(watch_id),))
    if not row:
        return None
    item = dict(row)
    item["last_alerts"] = jload(item.pop("last_alerts_json", None), []) or []
    return item


def list_watches(conn: sqlite3.Connection, limit: int = 50) -> List[Dict[str, Any]]:
    ensure_tables(conn)
    rows = query(
        conn,
        "SELECT * FROM research_watchlist ORDER BY id DESC LIMIT ?",
        (max(1, min(200, int(limit))),),
    )
    out: List[Dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["last_alerts"] = jload(item.pop("last_alerts_json", None), []) or []
        out.append(item)
    return out


def remove_watch(conn: sqlite3.Connection, watch_id: int) -> bool:
    ensure_tables(conn)
    cur = conn.execute("DELETE FROM research_watchlist WHERE id=?", (int(watch_id),))
    conn.commit()
    return cur.rowcount > 0


def check_watchlist(
    conn: sqlite3.Connection,
    *,
    watch_id: Optional[int] = None,
    online: bool = True,
    auto_ingest_drafts: bool = False,
    timeout_seconds: float = 8.0,
    sources: Optional[Sequence[Tuple[str, Callable[..., List[Dict[str, Any]]]]]] = None,
    inbox_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Scan one or all watched research topics for new external papers not yet in local KB."""
    ensure_tables(conn)
    if watch_id is not None:
        one = get_watch(conn, int(watch_id))
        targets = [one] if one else []
    else:
        targets = list_watches(conn, limit=50)

    checked_items: List[Dict[str, Any]] = []
    total_new_alerts = 0
    total_drafts_added = 0
    now = utcnow()

    for w in targets:
        cslug = w.get("cipher_slug")
        cname = None
        if cslug:
            crow = query_one(conn, "SELECT name FROM ciphers WHERE slug=?", (cslug,))
            if crow:
                cname = str(crow["name"] or "")
        if online:
            res = prior_art.search_online_literature(
                conn,
                w["topic"],
                cipher_name=cname,
                cipher_slug=cslug,
                method=w.get("method"),
                since=str(w.get("since") or "2024-01-01"),
                limit_per_source=5,
                timeout_seconds=timeout_seconds,
                sources=sources,
                auto_ingest_drafts=auto_ingest_drafts,
                inbox_path=inbox_path,
            )
        else:
            res = {
                "online_status": "offline_kb_only",
                "hit_count": 0,
                "new_not_in_kb_count": 0,
                "new_not_in_kb": [],
                "draft_ingest": None,
            }

        new_papers = list(res.get("new_not_in_kb") or [])
        draft_added = int(((res.get("draft_ingest") or {}).get("added_count")) or 0)
        total_new_alerts += len(new_papers)
        total_drafts_added += draft_added

        conn.execute(
            "UPDATE research_watchlist SET last_checked_at=?, last_online_status=?, "
            "last_hits_count=?, last_new_count=?, last_alerts_json=? WHERE id=?",
            (
                now,
                str(res.get("online_status") or "offline_kb_only"),
                int(res.get("hit_count") or 0),
                len(new_papers),
                jdump(new_papers[:8]),
                int(w["id"]),
            ),
        )
        conn.commit()
        checked_items.append({
            "watch_id": w["id"],
            "topic": w["topic"],
            "cipher_slug": cslug,
            "method": w.get("method"),
            "online_status": res.get("online_status"),
            "hit_count": int(res.get("hit_count") or 0),
            "new_alerts_count": len(new_papers),
            "new_alerts": new_papers[:5],
            "drafts_added": draft_added,
        })

    return {
        "ok": True,
        "checked_count": len(checked_items),
        "total_new_alerts": total_new_alerts,
        "total_drafts_added": total_drafts_added,
        "checked_at": now,
        "items": checked_items,
    }


def schedule_instructions(
    *,
    hour: int = 8,
    minute: int = 30,
    auto_ingest_drafts: bool = True,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Generate copy-ready OS scheduler commands (Windows Task Scheduler & Linux/macOS cron)
    for unattended daily anti-scoop watchlist monitoring."""
    import sys

    h = max(0, min(23, int(hour)))
    m = max(0, min(59, int(minute)))
    hhmm = f"{h:02d}:{m:02d}"
    py_exe = sys.executable
    flags = " --auto-ingest-drafts" if auto_ingest_drafts else ""
    win_cmd = (
        f'schtasks /Create /SC DAILY /TN "SymAgentWatchlistCheck" '
        f'/TR "\\"{py_exe}\\" -m symagent watch check{flags}" /ST {hhmm} /F'
    )
    work_dir = str(repo_root) if repo_root else "."
    cron_line = f"{m} {h} * * * cd \"{work_dir}\" && \"{py_exe}\" -m symagent watch check{flags} >> data/watchlist_cron.log 2>&1"
    return {
        "ok": True,
        "time": hhmm,
        "auto_ingest_drafts": auto_ingest_drafts,
        "windows_schtasks": win_cmd,
        "linux_macos_crontab": cron_line,
    }
