"""Best-effort sandboxed execution helpers for agent-written code.

The agent framework must never execute model-generated code directly in the
controller process.  This module provides:

* workspace-relative path validation (no escape / no symlink traversal);
* environment sanitisation (secrets removed via :func:`symagent.config.sandbox_env`);
* process-group isolation with timeout, cancellation and output caps;
* optional POSIX core/file-size limits when ``resource`` is available.

It is intentionally dependency-free and works on Windows (Job/process-group
kill fallback) as well as Linux/WSL.  It is a *process* boundary, not a full
security sandbox; hostile local code should additionally be run inside a
container/VM.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

from .config import WORKSPACE_DIR, sandbox_env

try:  # POSIX only
    import resource  # type: ignore
except Exception:  # pragma: no cover - Windows
    resource = None  # type: ignore

MAX_OUTPUT_BYTES = 200_000


def safe_workspace_path(root: Path | str, rel: str, *, create_parent: bool = False) -> Path:
    """Resolve *rel* inside *root*, rejecting absolute paths, ``..`` and symlinks."""
    if not isinstance(rel, str) or not rel.strip() or "\x00" in rel:
        raise ValueError("path must be a non-empty relative path")
    root_path = Path(root).resolve()
    raw = Path(rel)
    if raw.is_absolute():
        raise ValueError("absolute paths are not allowed")
    cursor = root_path
    for part in raw.parts:
        if part in ("", ".", ".."):
            if part == "..":
                raise ValueError("path escapes the workspace")
            continue
        cursor = cursor / part
        if cursor.exists() and cursor.is_symlink():
            raise ValueError("symlinks are not allowed in workspace paths")
    target = (root_path / raw).resolve()
    if target != root_path and root_path not in target.parents:
        raise ValueError("path escapes the workspace")
    if create_parent:
        target.parent.mkdir(parents=True, exist_ok=True)
    return target


def truncate_output(text: Optional[str], max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    data = (text or "").encode("utf-8", errors="replace")
    if len(data) <= max_bytes:
        return text or ""
    head = max_bytes // 2
    tail = max_bytes - head
    return (
        data[:head].decode("utf-8", errors="replace")
        + f"\n...[truncated {len(data) - max_bytes} bytes]...\n"
        + data[-tail:].decode("utf-8", errors="replace")
    )


def _kill_process_tree(proc: subprocess.Popen, *, posix_group: bool) -> None:
    if proc.poll() is not None:
        return
    try:
        if posix_group and os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        elif os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
            )
        else:
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _posix_limits():  # pragma: no cover - only attached on POSIX
    def _apply():
        if resource is None:
            return
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
        except Exception:
            pass
    return _apply


def run_python_code(
    code: str,
    *,
    workspace: Optional[Path | str] = None,
    timeout: float = 120.0,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
    cancel_event: Optional[threading.Event] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Run a Python snippet in a separate process and return a structured result."""
    started = time.time()
    ws = Path(workspace or WORKSPACE_DIR).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    env = sandbox_env()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    script_dir = ws / ".sandbox"
    script_dir.mkdir(parents=True, exist_ok=True)
    fd, script_name = tempfile.mkstemp(prefix="snippet_", suffix=".py", dir=str(script_dir))
    script_path = Path(script_name)
    out_path = script_dir / (script_path.stem + ".out")
    err_path = script_dir / (script_path.stem + ".err")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(code)
        stdout_handle = out_path.open("wb")
        stderr_handle = err_path.open("wb")
        popen_kwargs: Dict[str, Any] = {
            "cwd": str(ws),
            "env": env,
            "stdout": stdout_handle,
            "stderr": stderr_handle,
            "stdin": subprocess.DEVNULL,
        }
        posix_group = False
        if os.name == "posix":
            posix_group = True
            popen_kwargs["start_new_session"] = True
        else:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        if os.name == "posix" and hasattr(sys, "version_info"):
            popen_kwargs["preexec_fn"] = _posix_limits()
        proc = subprocess.Popen([sys.executable, "-B", str(script_path)], **popen_kwargs)
        timed_out = False
        cancelled = False
        deadline = started + max(0.1, float(timeout))
        try:
            while proc.poll() is None:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    _kill_process_tree(proc, posix_group=posix_group)
                    break
                if time.time() >= deadline:
                    timed_out = True
                    _kill_process_tree(proc, posix_group=posix_group)
                    break
                time.sleep(0.02)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc, posix_group=posix_group)
                proc.wait(timeout=2)
        finally:
            stdout_handle.close()
            stderr_handle.close()
        stdout = truncate_output(out_path.read_text(encoding="utf-8", errors="replace"), max_output_bytes)
        stderr = truncate_output(err_path.read_text(encoding="utf-8", errors="replace"), max_output_bytes)
        status = "cancelled" if cancelled else ("timeout" if timed_out else "completed")
        if proc.returncode not in (0, None) and status == "completed":
            status = "failed"
        return {
            "ok": status == "completed" and proc.returncode == 0,
            "status": status,
            "returncode": proc.returncode,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "stdout": stdout,
            "stderr": stderr,
            "duration_ms": int((time.time() - started) * 1000),
            "script_path": str(script_path),
        }
    finally:
        for path in (script_path, out_path, err_path):
            try:
                path.unlink(missing_ok=True)
            except Exception:
                pass
