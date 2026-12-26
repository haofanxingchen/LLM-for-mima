"""Detached worker for ``symagent.async_compute`` jobs.

Run as ``python -m symagent.compute_worker --job <job_id> [--db <sqlite>]``.
The worker never reads agent secrets: it receives only the sanitised sandbox
environment, records stdout/stderr to files, enforces a wall timeout, and
collects artifacts written to ``outputs/``.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from .config import sandbox_env
from .db import jdump, utcnow

TAIL_CHARS = 16000


def _tail(path: Path, limit: int = TAIL_CHARS) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return text[-limit:]


def _kill_tree(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            pgid = os.getpgid(proc.pid)
            if pgid != os.getpgrp():
                os.killpg(pgid, signal.SIGTERM)
                time.sleep(0.2)
                os.killpg(pgid, signal.SIGKILL)
            else:
                proc.terminate()
                time.sleep(0.2)
                proc.kill()
        except OSError:
            pass


def _collect_outputs(job_dir: Path, limit: int = 64) -> List[Dict[str, Any]]:
    outputs: List[Dict[str, Any]] = []
    root = job_dir / "outputs"
    if not root.is_dir():
        return outputs
    for path in sorted(root.rglob("*")):
        if len(outputs) >= limit:
            break
        if path.is_file():
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            outputs.append({"name": str(path.relative_to(root)).replace("\\", "/"), "bytes": size})
    return outputs


def run_job(db_path: str, job_id: str) -> int:
    from .db import connect, init_db

    conn = init_db(Path(db_path))
    row = conn.execute("SELECT * FROM compute_jobs WHERE job_id=?", (job_id,)).fetchone()
    if not row:
        print(f"job not found: {job_id}", file=sys.stderr)
        return 2
    job = dict(row)
    job_dir = Path(job["job_dir"])
    timeout = float(job.get("timeout_seconds") or 600)
    args = json.loads(job.get("args_json") or "[]") or []
    program = job_dir / "program.py"
    stdout_path = job_dir / "stdout.log"
    stderr_path = job_dir / "stderr.log"
    (job_dir / "outputs").mkdir(parents=True, exist_ok=True)

    conn.execute(
        "UPDATE compute_jobs SET status='running', pid=?, started_at=? WHERE job_id=?",
        (os.getpid(), utcnow(), job_id),
    )
    conn.commit()

    env = sandbox_env()
    env["SYMAGENT_JOB_DIR"] = str(job_dir)
    env["SYMAGENT_OUTPUT_DIR"] = str(job_dir / "outputs")
    env["SYMAGENT_DB"] = str(db_path)
    env["PYTHONUNBUFFERED"] = "1"

    status = "failed"
    returncode = None
    error = None
    started = time.monotonic()
    try:
        with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
            proc = subprocess.Popen(
                [sys.executable, "-u", str(program), *args],
                cwd=str(job_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                start_new_session=(os.name != "nt"),
            )
            try:
                returncode = proc.wait(timeout=max(1.0, timeout))
                status = "completed" if returncode == 0 else "failed"
            except subprocess.TimeoutExpired:
                _kill_tree(proc)
                try:
                    returncode = proc.wait(timeout=5)
                except Exception:
                    returncode = None
                status = "timeout"
                error = f"timeout after {timeout:.1f}s"
    except Exception as exc:  # pragma: no cover - defensive
        error = f"{type(exc).__name__}: {exc}"
        status = "failed"
    elapsed = round(time.monotonic() - started, 3)
    result_path = job_dir / "outputs" / "result.json"
    result: Any = None
    if result_path.is_file():
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except Exception as exc:
            error = (error + "; " if error else "") + f"invalid result.json: {exc}"
    outputs = _collect_outputs(job_dir)
    stdout = _tail(stdout_path)
    stderr = _tail(stderr_path)
    conn.execute(
        "UPDATE compute_jobs SET status=?, pid=NULL, returncode=?, stdout=?, stderr=?, "
        "result_json=?, outputs_json=?, error=?, finished_at=? WHERE job_id=?",
        (
            status, returncode, stdout, stderr,
            jdump(result) if result is not None else None,
            jdump(outputs), error, utcnow(), job_id,
        ),
    )
    conn.commit()
    conn.close()
    return 0


def main(argv: Any = None) -> int:
    parser = argparse.ArgumentParser(prog="symagent.compute_worker")
    parser.add_argument("--job", required=True)
    parser.add_argument("--db", default=None)
    args = parser.parse_args(argv)
    db_path = args.db or os.environ.get("SYMAGENT_DB")
    if not db_path:
        from .config import DB_PATH

        db_path = str(DB_PATH)
    return run_job(db_path, args.job)


if __name__ == "__main__":
    raise SystemExit(main())
