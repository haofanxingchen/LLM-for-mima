"""Durable asynchronous compute jobs backed by SQLite and sandboxed workers."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import DATA_DIR, WORKSPACE_DIR
from .db import jdump, jload, query, query_one, utcnow
from .sandbox import run_python_code

TERMINAL_STATUSES = ("completed", "failed", "timeout", "cancelled", "error")


class AsyncComputeManager:
    """Small process-backed job manager with SQLite persistence.

    Jobs survive in the database across controller restarts (queued/running rows
    are marked abandoned by :func:`recover_stale_jobs` when a new manager starts
    in a fresh process).  Concurrency is bounded per manager instance.
    """

    def __init__(self, max_workers: int = 2):
        self.max_workers = max(1, int(max_workers))
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers,
                                             thread_name_prefix="symagent-compute")
        self._events: Dict[int, threading.Event] = {}
        self._lock = threading.Lock()

    def shutdown(self, wait: bool = False) -> None:
        with self._lock:
            for event in self._events.values():
                event.set()
        self._executor.shutdown(wait=wait, cancel_futures=True)

    @staticmethod
    def _db_path(conn: sqlite3.Connection) -> str:
        row = query_one(conn, "PRAGMA database_list")
        path = row["file"] if row else ""
        if not path:
            path = str(DATA_DIR / "symagent.sqlite3")
        return path

    def submit(self, conn: sqlite3.Connection, code: str, *,
               timeout_seconds: float = 120.0,
               kind: str = "python",
               requested_by: str = "agent",
               session_id: Optional[int] = None,
               workspace: Optional[str] = None) -> Dict[str, Any]:
        if not isinstance(code, str) or not code.strip():
            raise ValueError("code must be a non-empty string")
        timeout = max(0.1, min(float(timeout_seconds), 7200.0))
        db_path = self._db_path(conn)
        ws = str(Path(workspace or WORKSPACE_DIR).resolve())
        cur = conn.execute(
            "INSERT INTO compute_jobs (kind,code,status,timeout_seconds,requested_by,session_id,workspace,created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (kind, code, "queued", timeout, requested_by, session_id, ws, utcnow()),
        )
        conn.commit()
        job_id = int(cur.lastrowid)
        event = threading.Event()
        with self._lock:
            self._events[job_id] = event
        self._executor.submit(self._run_job, db_path, job_id, Path(ws), timeout, event)
        return self.get(conn, job_id) or {"id": job_id, "status": "queued"}

    def _connect(self, db_path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _run_job(self, db_path: str, job_id: int, workspace: Path,
                 timeout: float, event: threading.Event) -> None:
        conn = self._connect(db_path)
        try:
            row = query_one(conn, "SELECT * FROM compute_jobs WHERE id=?", (job_id,))
            if not row or row["status"] == "cancelled":
                return
            conn.execute(
                "UPDATE compute_jobs SET status='running', started_at=? WHERE id=?",
                (utcnow(), job_id),
            )
            conn.commit()
            result = run_python_code(
                str(row["code"]), workspace=workspace, timeout=timeout,
                cancel_event=event,
            )
            status = result.get("status") or "error"
            if status == "timeout":
                status = "timeout"
            elif status == "cancelled":
                status = "cancelled"
            elif result.get("returncode") == 0:
                status = "completed"
            elif status == "completed":
                status = "failed"
            conn.execute(
                "UPDATE compute_jobs SET status=?, stdout=?, stderr=?, returncode=?, "
                "timed_out=?, error=?, result_json=?, finished_at=? WHERE id=?",
                (
                    status,
                    result.get("stdout", ""),
                    result.get("stderr", ""),
                    result.get("returncode"),
                    1 if result.get("timed_out") else 0,
                    None if status == "completed" else (result.get("stderr") or status),
                    jdump({
                        "duration_ms": result.get("duration_ms"),
                        "status": status,
                        "timed_out": bool(result.get("timed_out")),
                        "cancelled": bool(result.get("cancelled")),
                    }),
                    utcnow(),
                    job_id,
                ),
            )
            conn.commit()
        except Exception as exc:  # pragma: no cover - defensive
            try:
                conn.execute(
                    "UPDATE compute_jobs SET status='error', error=?, finished_at=? WHERE id=?",
                    (str(exc)[:1000], utcnow(), job_id),
                )
                conn.commit()
            except Exception:
                pass
        finally:
            conn.close()
            with self._lock:
                self._events.pop(job_id, None)

    def get(self, conn: sqlite3.Connection, job_id: int) -> Optional[Dict[str, Any]]:
        row = query_one(conn, "SELECT * FROM compute_jobs WHERE id=?", (int(job_id),))
        if not row:
            return None
        item = dict(row)
        item["result"] = jload(item.pop("result_json", None), {}) or {}
        return item

    def list(self, conn: sqlite3.Connection, *, limit: int = 20,
             status: Optional[str] = None) -> List[Dict[str, Any]]:
        sql = ("SELECT id,kind,status,timeout_seconds,requested_by,session_id,"
               "returncode,timed_out,error,created_at,started_at,finished_at "
               "FROM compute_jobs")
        params: list = []
        if status:
            sql += " WHERE status=?"
            params.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        return [dict(r) for r in query(conn, sql, params)]

    def cancel(self, conn: sqlite3.Connection, job_id: int) -> Dict[str, Any]:
        row = query_one(conn, "SELECT * FROM compute_jobs WHERE id=?", (int(job_id),))
        if not row:
            return {"ok": False, "error": "job not found"}
        if row["status"] in TERMINAL_STATUSES:
            return {"ok": True, "job": self.get(conn, job_id)}
        conn.execute(
            "UPDATE compute_jobs SET status='cancelled', finished_at=?, error='cancelled by user' "
            "WHERE id=? AND status IN ('queued','running')",
            (utcnow(), int(job_id)),
        )
        conn.commit()
        with self._lock:
            event = self._events.get(int(job_id))
            if event:
                event.set()
        return {"ok": True, "job": self.get(conn, job_id)}

    def wait(self, conn: sqlite3.Connection, job_id: int,
             timeout: float = 60.0, poll_interval: float = 0.05) -> Optional[Dict[str, Any]]:
        deadline = time.time() + max(0.1, float(timeout))
        while time.time() < deadline:
            job = self.get(conn, job_id)
            if not job or job["status"] in TERMINAL_STATUSES:
                return job
            time.sleep(poll_interval)
        return self.get(conn, job_id)


def recover_stale_jobs(conn: sqlite3.Connection) -> Dict[str, int]:
    """Mark jobs left queued/running by a previous controller process as error."""
    queued = conn.execute(
        "UPDATE compute_jobs SET status='error', error='stale queued job recovered on startup', "
        "finished_at=? WHERE status='queued'",
        (utcnow(),),
    ).rowcount
    running = conn.execute(
        "UPDATE compute_jobs SET status='error', error='stale running job recovered on startup', "
        "finished_at=? WHERE status='running'",
        (utcnow(),),
    ).rowcount
    conn.commit()
    return {"queued": int(queued or 0), "running": int(running or 0)}
