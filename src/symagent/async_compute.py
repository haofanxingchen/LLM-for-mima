"""Isolated asynchronous long-running compute jobs.

Long SAT/C++/Python searches should not block an agent wake.  ``submit_job``
starts a detached ``python -m symagent.compute_worker`` process that executes
the job script in its own directory with a timeout, captures stdout/stderr,
and collects artifacts written to ``outputs/``.  Job state lives in the
``compute_jobs`` table so other CLI invocations and agent sessions can poll,
cancel, and read results.

This is a lightweight cross-platform adaptation of CipherLab's
``AsyncComputeManager`` (no seccomp/RLIMIT on Windows; failures are reported
honestly rather than silently swallowed).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import DATA_DIR, ROOT, sandbox_env
from .db import jdump, jload, query, query_one, utcnow

ACTIVE_STATUSES = ("queued", "running")
DEFAULT_MAX_CONCURRENT = 2
MAX_OUTPUT_FILES = 64
MAX_CODE_CHARS = 200_000
MAX_TIMEOUT_SECONDS = 7200.0


class ComputeLimitError(ValueError):
    """Raised when a job would exceed the concurrency limit or input limits."""


def compute_root() -> Path:
    raw = os.environ.get("SYMAGENT_COMPUTE_DIR")
    return Path(raw) if raw else DATA_DIR / "compute_jobs"


def _ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS compute_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id TEXT UNIQUE NOT NULL,
            label TEXT,
            kind TEXT DEFAULT 'python',
            status TEXT DEFAULT 'queued',
            pid INTEGER,
            timeout_seconds REAL,
            fingerprint TEXT,
            session_id INTEGER,
            role TEXT,
            job_dir TEXT,
            code TEXT,
            args_json TEXT,
            returncode INTEGER,
            stdout TEXT,
            stderr TEXT,
            result_json TEXT,
            outputs_json TEXT,
            error TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            started_at TEXT,
            finished_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_compute_jobs_status ON compute_jobs(status, created_at);
        """
    )
    conn.commit()


def _db_path_for(conn: sqlite3.Connection) -> str:
    try:
        row = conn.execute("PRAGMA database_list").fetchone()
        main = str(row[2] or "") if row else ""
    except sqlite3.Error:
        main = ""
    if main and not main.startswith(":"):
        return main
    from .config import DB_PATH

    return str(DB_PATH)


def _pid_alive(pid: Optional[int]) -> bool:
    if not pid:
        return False
    pid = int(pid)
    if os.name == "nt":
        try:
            import ctypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                code = ctypes.c_ulong(0)
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _kill_tree(pid: Optional[int]) -> None:
    if not pid:
        return
    pid = int(pid)
    if os.name == "nt":
        with_suppress = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=with_suppress,
            check=False,
        )
        return
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except OSError:
        pass
    time.sleep(0.2)
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        pass


def _row(conn: sqlite3.Connection, job_id: str) -> Optional[sqlite3.Row]:
    return query_one(conn, "SELECT * FROM compute_jobs WHERE job_id=?", (str(job_id),))


def _decode(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    item = dict(row)
    item["args"] = jload(item.pop("args_json", None), []) or []
    item["result"] = jload(item.pop("result_json", None), None)
    item["outputs"] = jload(item.pop("outputs_json", None), []) or []
    return item


def recover_stale(conn: sqlite3.Connection, *, grace_seconds: float = 8.0) -> int:
    """Mark queued/running jobs failed when their worker process is gone."""
    _ensure_tables(conn)
    rows = query(conn, "SELECT * FROM compute_jobs WHERE status IN ('queued','running')")
    changed = 0
    now = dt.datetime.now(dt.timezone.utc)
    for row in rows:
        item = dict(row)
        pid = item.get("pid")
        created = str(item.get("created_at") or "")
        try:
            age = (now - dt.datetime.fromisoformat(created.replace("Z", "+00:00"))).total_seconds()
        except Exception:
            age = 9999
        if pid:
            alive = _pid_alive(int(pid))
        else:
            alive = age < grace_seconds  # worker still starting up
        if alive:
            continue
        conn.execute(
            "UPDATE compute_jobs SET status='failed', error=?, finished_at=? WHERE job_id=? "
            "AND status IN ('queued','running')",
            ("worker process exited without finalizing job (stale)", utcnow(), item["job_id"]),
        )
        changed += 1
    if changed:
        conn.commit()
    return changed


def submit_job(conn: sqlite3.Connection, *, code: str, timeout: float = 600.0,
               label: Optional[str] = None, args: Optional[List[str]] = None,
               max_concurrent: int = DEFAULT_MAX_CONCURRENT, session_id: Optional[int] = None,
               role: Optional[str] = None, dedupe: bool = True) -> Dict[str, Any]:
    _ensure_tables(conn)
    recover_stale(conn)
    code = str(code or "")
    if not code.strip():
        raise ComputeLimitError("compute code must not be empty")
    if len(code) > MAX_CODE_CHARS:
        raise ComputeLimitError(f"compute code too large: {len(code)} > {MAX_CODE_CHARS} chars")
    timeout = float(timeout or 600.0)
    if timeout <= 0:
        raise ComputeLimitError("timeout must be positive")
    timeout = min(timeout, MAX_TIMEOUT_SECONDS)
    args = [str(a) for a in (args or [])]
    active = query(conn, "SELECT * FROM compute_jobs WHERE status IN ('queued','running')")
    fingerprint = hashlib.sha256((code + "\n" + json.dumps(args)).encode("utf-8")).hexdigest()[:16]
    if dedupe:
        for row in active:
            if row["fingerprint"] == fingerprint:
                item = _decode(row) or {}
                item["duplicate"] = True
                return item
    if len(active) >= max(1, int(max_concurrent)):
        raise ComputeLimitError(
            f"并发异步作业已达上限 {max_concurrent}（活跃：{[r['job_id'] for r in active]}）；"
            "请等待/取消后再提交，或先读取已有作业结果。"
        )
    job_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    job_dir = compute_root() / job_id
    (job_dir / "outputs").mkdir(parents=True, exist_ok=True)
    (job_dir / "program.py").write_text(code, encoding="utf-8")
    (job_dir / "job.json").write_text(
        json.dumps({"job_id": job_id, "label": label, "args": args, "timeout": timeout},
                   ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    conn.execute(
        "INSERT INTO compute_jobs (job_id,label,kind,status,timeout_seconds,fingerprint,"
        "session_id,role,job_dir,code,args_json,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (job_id, label or code.strip().splitlines()[0][:80], "python", "queued", timeout,
         fingerprint, session_id, role, str(job_dir), code, jdump(args), utcnow()),
    )
    conn.commit()
    db_path = _db_path_for(conn)
    env = sandbox_env()
    env["SYMAGENT_DB"] = db_path
    env["SYMAGENT_JOB_DIR"] = str(job_dir)
    env["SYMAGENT_OUTPUT_DIR"] = str(job_dir / "outputs")
    env["PYTHONUNBUFFERED"] = "1"
    cmd = [sys.executable, "-m", "symagent.compute_worker", "--job", job_id, "--db", db_path]
    kwargs: Dict[str, Any] = {
        "cwd": str(job_dir),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kwargs)
    conn.execute(
        "UPDATE compute_jobs SET pid=? WHERE job_id=? AND status IN ('queued','running')",
        (int(proc.pid), job_id),
    )
    conn.commit()
    return {**(_decode(_row(conn, job_id)) or {}), "duplicate": False}


def get_job(conn: sqlite3.Connection, job_id: str) -> Optional[Dict[str, Any]]:
    _ensure_tables(conn)
    recover_stale(conn)
    return _decode(_row(conn, str(job_id)))


def list_jobs(conn: sqlite3.Connection, status: Optional[str] = None,
              limit: int = 20) -> List[Dict[str, Any]]:
    _ensure_tables(conn)
    recover_stale(conn)
    sql = "SELECT * FROM compute_jobs"
    params: List[Any] = []
    if status:
        sql += " WHERE status=?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    out = []
    for row in query(conn, sql, params):
        item = _decode(row) or {}
        item.pop("code", None)
        out.append(item)
    return out


def wait_job(conn: sqlite3.Connection, job_id: str, timeout: float = 120.0,
             poll: float = 0.25) -> Dict[str, Any]:
    deadline = time.monotonic() + max(0.5, float(timeout))
    last = None
    while time.monotonic() < deadline:
        last = get_job(conn, job_id)
        if not last:
            raise ValueError(f"compute job not found: {job_id}")
        if last["status"] not in ACTIVE_STATUSES:
            return {**last, "waited_timed_out": False}
        time.sleep(poll)
    if last is None:
        last = get_job(conn, job_id) or {}
    return {**last, "waited_timed_out": True}


def cancel_job(conn: sqlite3.Connection, job_id: str) -> Dict[str, Any]:
    _ensure_tables(conn)
    job = get_job(conn, job_id)
    if not job:
        raise ValueError(f"compute job not found: {job_id}")
    if job["status"] in ACTIVE_STATUSES:
        _kill_tree(job.get("pid"))
        conn.execute(
            "UPDATE compute_jobs SET status='cancelled', error='cancelled by user', finished_at=? "
            "WHERE job_id=? AND status IN ('queued','running')",
            (utcnow(), job_id),
        )
        conn.commit()
    return get_job(conn, job_id) or {}


def read_output(conn: sqlite3.Connection, job_id: str, name: Optional[str] = None,
                max_chars: int = 12000) -> Dict[str, Any]:
    job = get_job(conn, job_id)
    if not job:
        raise ValueError(f"compute job not found: {job_id}")
    if not name or name in ("stdout", "stdout.log"):
        return {"name": "stdout", "text": str(job.get("stdout") or "")[-max_chars:]}
    if name in ("stderr", "stderr.log"):
        return {"name": "stderr", "text": str(job.get("stderr") or "")[-max_chars:]}
    if name in ("result", "result.json"):
        return {"name": "result", "result": job.get("result")}
    safe = name.replace("\\", "/").lstrip("/")
    if ".." in safe.split("/"):
        raise ValueError("invalid output name")
    job_dir = Path(job.get("job_dir") or "")
    candidate = (job_dir / "outputs" / safe).resolve()
    outputs_root = (job_dir / "outputs").resolve()
    if outputs_root not in candidate.parents and candidate != outputs_root:
        raise ValueError("output path escapes job outputs directory")
    if not candidate.is_file():
        raise ValueError(f"output file not found: {name}")
    return {"name": name, "text": candidate.read_text(encoding="utf-8", errors="replace")[-max_chars:]}


def collect_outputs(job_dir: Path) -> List[Dict[str, Any]]:
    outputs_dir = job_dir / "outputs"
    items: List[Dict[str, Any]] = []
    if not outputs_dir.is_dir():
        return items
    for path in sorted(outputs_dir.rglob("*")):
        if len(items) >= MAX_OUTPUT_FILES:
            break
        if path.is_file():
            rel = str(path.relative_to(outputs_dir)).replace("\\", "/")
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            items.append({"name": rel, "bytes": size})
    return items


def clear_job_dir(job_id: str) -> None:
    """Remove a finished job's scratch directory (best effort)."""
    target = compute_root() / job_id
    if target.is_dir():
        shutil.rmtree(target, ignore_errors=True)


def markdown_jobs(jobs: List[Dict[str, Any]]) -> str:
    lines = ["# 异步计算作业", ""]
    if not jobs:
        lines.append("暂无作业。用 `symagent compute-submit --file job.py` 提交。")
        return "\n".join(lines)
    for job in jobs:
        lines.append(
            f"- `{job['job_id']}` [{job['status']}] {job.get('label') or '-'} "
            f"（timeout={job.get('timeout_seconds')}s，created={job.get('created_at')}）"
        )
        if job.get("error"):
            lines.append(f"  - error: {job['error']}")
        if job.get("outputs"):
            lines.append(f"  - outputs: {', '.join(o['name'] for o in job['outputs'])}")
    return "\n".join(lines)
