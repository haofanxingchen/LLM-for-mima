"""Persistent Web Background Job Queue & Team Dispatch (CipherLab web_jobs/web_dispatch style).

Allows users to submit long-running research jobs (multi-role team campaigns,
autonomous Copilot runs, 5-challenge blind benchmarks, paper reproductions, and
frontier demos) from the Web UI without blocking HTTP requests, with serial
SQLite-safe execution, cancellation, retry, and stale-job recovery.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .db import init_db, jdump, jload, query, utcnow

_LOCK = threading.Lock()
_WORKER_STARTED = False


def ensure_web_jobs_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS web_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_type TEXT NOT NULL,
            title TEXT NOT NULL,
            params_json TEXT NOT NULL,
            status TEXT NOT NULL,
            result_json TEXT,
            error TEXT,
            elapsed_seconds REAL,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT
        )
        """
    )
    conn.commit()


def recover_stale_jobs(conn: sqlite3.Connection) -> int:
    ensure_web_jobs_table(conn)
    cur = conn.execute(
        "UPDATE web_jobs SET status='failed', error='interrupted before completion', finished_at=? "
        "WHERE status='running'",
        (utcnow(),),
    )
    conn.commit()
    return int(cur.rowcount or 0)


def _execute_one(conn: sqlite3.Connection, job_type: str, params: Dict[str, Any]) -> Dict[str, Any]:
    jt = str(job_type or "").strip().lower()
    if jt == "copilot":
        from . import copilot

        return copilot.execute_copilot_request(
            conn,
            str(params.get("prompt") or ""),
            mode=str(params.get("mode") or "auto"),
            plan_only=False,
        )
    if jt == "team":
        from . import team

        roles_raw = params.get("roles")
        roles_list = (
            [r.strip() for r in roles_raw.split(",") if r.strip()]
            if isinstance(roles_raw, str)
            else (list(roles_raw) if roles_raw else None)
        )
        return team.run_team(
            conn,
            goal=str(params.get("goal") or ""),
            roles_list=roles_list,
            cipher=params.get("cipher") or None,
            method=params.get("method") or None,
            max_tool_rounds=int(params.get("max_tool_rounds") or 6),
        )
    if jt == "blind_bench":
        from .analysis import blind_bench

        return blind_bench.run_blind_discovery_benchmark(
            timeout=float(params.get("timeout") or 20.0),
            seed=int(params.get("seed") or 2026),
        )
    if jt == "repro_paper":
        from .analysis import paper_repro_suite

        return paper_repro_suite.run_reproduction(str(params.get("paper") or ""))
    if jt == "frontier_demo":
        from . import web_console

        return web_console.run_workbench_action(conn, "frontier_demo", {"demo": str(params.get("demo") or "deoxys")})
    raise ValueError(f"unsupported web job_type: {job_type}")


def run_job_sync(conn: sqlite3.Connection, job_id: int) -> Dict[str, Any]:
    """Execute a single queued web job synchronously (also called by the background worker)."""
    ensure_web_jobs_table(conn)
    rows = query(conn, "SELECT * FROM web_jobs WHERE id=?", (int(job_id),))
    if not rows:
        raise ValueError(f"web job #{job_id} not found")
    row = dict(rows[0])
    if row["status"] == "cancelled":
        return get_job(conn, int(job_id)) or row

    t0 = time.time()
    conn.execute("UPDATE web_jobs SET status='running', started_at=?, error=NULL WHERE id=?", (utcnow(), int(job_id)))
    conn.commit()
    try:
        params = jload(row["params_json"], {})
        res = _execute_one(conn, row["job_type"], params)
        elapsed = round(time.time() - t0, 4)
        # Re-check cancellation before marking completed
        cur_row = query(conn, "SELECT status FROM web_jobs WHERE id=?", (int(job_id),))
        final_status = "cancelled" if (cur_row and cur_row[0]["status"] == "cancelled") else "completed"
        conn.execute(
            "UPDATE web_jobs SET status=?, result_json=?, elapsed_seconds=?, finished_at=? WHERE id=?",
            (final_status, jdump(res), elapsed, utcnow(), int(job_id)),
        )
        conn.commit()
    except Exception as exc:
        elapsed = round(time.time() - t0, 4)
        conn.execute(
            "UPDATE web_jobs SET status='failed', error=?, elapsed_seconds=?, finished_at=? WHERE id=?",
            (str(exc), elapsed, utcnow(), int(job_id)),
        )
        conn.commit()
    return get_job(conn, int(job_id)) or {}


def _worker_loop(db_path: Optional[Path]) -> None:
    while True:
        conn = init_db(db_path) if db_path is not None else init_db()
        try:
            ensure_web_jobs_table(conn)
            rows = query(conn, "SELECT id FROM web_jobs WHERE status='queued' ORDER BY id ASC LIMIT 1")
            if not rows:
                return
            job_id = int(rows[0]["id"])
            run_job_sync(conn, job_id)
        finally:
            conn.close()


def _kick_worker(db_path: Optional[Path]) -> None:
    global _WORKER_STARTED
    with _LOCK:
        if _WORKER_STARTED:
            return
        _WORKER_STARTED = True

    def _run():
        global _WORKER_STARTED
        try:
            _worker_loop(db_path)
        finally:
            with _LOCK:
                _WORKER_STARTED = False

    t = threading.Thread(target=_run, daemon=True)
    t.start()


def submit_job(
    conn: sqlite3.Connection,
    *,
    job_type: str,
    title: str,
    params: Optional[Dict[str, Any]] = None,
    start_background: bool = True,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    ensure_web_jobs_table(conn)
    jt = str(job_type or "").strip().lower()
    if jt not in ("copilot", "team", "blind_bench", "repro_paper", "frontier_demo"):
        raise ValueError(f"unsupported job_type: {jt}")
    clean_title = (title or jt).strip()[:160]
    cur = conn.execute(
        "INSERT INTO web_jobs (job_type, title, params_json, status, created_at) VALUES (?,?,?,?,?)",
        (jt, clean_title, jdump(params or {}), "queued", utcnow()),
    )
    conn.commit()
    job_id = int(cur.lastrowid)
    if start_background:
        _kick_worker(db_path)
    return get_job(conn, job_id) or {"id": job_id, "status": "queued"}


def cancel_job(conn: sqlite3.Connection, job_id: int) -> Dict[str, Any]:
    ensure_web_jobs_table(conn)
    rows = query(conn, "SELECT * FROM web_jobs WHERE id=?", (int(job_id),))
    if not rows:
        raise ValueError(f"web job #{job_id} not found")
    if rows[0]["status"] in ("queued", "running"):
        conn.execute("UPDATE web_jobs SET status='cancelled', finished_at=? WHERE id=?", (utcnow(), int(job_id)))
        conn.commit()
    return get_job(conn, int(job_id)) or {}


def retry_job(
    conn: sqlite3.Connection,
    job_id: int,
    *,
    start_background: bool = True,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    ensure_web_jobs_table(conn)
    rows = query(conn, "SELECT * FROM web_jobs WHERE id=?", (int(job_id),))
    if not rows:
        raise ValueError(f"web job #{job_id} not found")
    r = dict(rows[0])
    return submit_job(
        conn,
        job_type=r["job_type"],
        title=r["title"],
        params=jload(r["params_json"], {}),
        start_background=start_background,
        db_path=db_path,
    )


def get_job(conn: sqlite3.Connection, job_id: int) -> Optional[Dict[str, Any]]:
    ensure_web_jobs_table(conn)
    rows = query(conn, "SELECT * FROM web_jobs WHERE id=?", (int(job_id),))
    if not rows:
        return None
    r = dict(rows[0])
    r["params"] = jload(r["params_json"], {})
    r["result"] = jload(r["result_json"], None)
    return r


def list_jobs(conn: sqlite3.Connection, limit: int = 30) -> List[Dict[str, Any]]:
    ensure_web_jobs_table(conn)
    rows = query(conn, "SELECT * FROM web_jobs ORDER BY id DESC LIMIT ?", (int(limit),))
    out: List[Dict[str, Any]] = []
    for row in rows:
        r = dict(row)
        r["params"] = jload(r["params_json"], {})
        r["result"] = jload(r["result_json"], None)
        out.append(r)
    return out
