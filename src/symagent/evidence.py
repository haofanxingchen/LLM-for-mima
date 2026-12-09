"""Evidence records for experiments and LLM-generated plans."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import sqlite3

from .db import jdump, query, query_one


def _sha256(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    p = Path(path)
    if not p.exists() or not p.is_file():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _git_commit() -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parents[2]),
            capture_output=True,
            text=True,
            timeout=5,
        )
        return out.stdout.strip() if out.returncode == 0 else None
    except Exception:
        return None


def _versions() -> Dict[str, Optional[str]]:
    import importlib.metadata

    out: Dict[str, Optional[str]] = {}
    for name in ("ortools", "python-sat", "torch", "flask"):
        try:
            out[name] = importlib.metadata.version(name)
        except Exception:
            out[name] = None
    return out


def record_evidence(
    conn: sqlite3.Connection,
    kind: str,
    payload: Optional[Dict[str, Any]] = None,
    path: Optional[str] = None,
    experiment_id: Optional[int] = None,
    plan_id: Optional[int] = None,
) -> int:
    cur = conn.execute(
        "INSERT INTO evidence (experiment_id,plan_id,kind,path,sha256,payload_json) VALUES (?,?,?,?,?,?)",
        (experiment_id, plan_id, kind, path, _sha256(path), jdump(payload or {})),
    )
    conn.commit()
    return int(cur.lastrowid)


def record_experiment_evidence(conn: sqlite3.Connection, exp: Dict[str, Any],
                               plan_id: Optional[int] = None) -> int:
    payload = {
        "experiment_id": exp.get("id"),
        "slug": exp.get("slug"),
        "status": exp.get("status"),
        "cipher_slug": exp.get("cipher_slug"),
        "method": exp.get("method"),
        "engine": (json.loads(exp.get("config_json") or "{}") or {}).get("engine"),
        "python": sys.version,
        "platform": platform.platform(),
        "git_commit": _git_commit(),
        "versions": _versions(),
        "config_sha256": hashlib.sha256((exp.get("config_json") or "").encode()).hexdigest()
        if exp.get("config_json")
        else None,
        "best_result_sha256": hashlib.sha256((exp.get("best_result_json") or "").encode()).hexdigest()
        if exp.get("best_result_json")
        else None,
    }
    return record_evidence(
        conn,
        "experiment_bundle",
        payload=payload,
        path=exp.get("report_path"),
        experiment_id=int(exp["id"]) if exp.get("id") is not None else None,
        plan_id=plan_id,
    )


def list_evidence(conn: sqlite3.Connection, experiment_id: Optional[int] = None,
                  plan_id: Optional[int] = None, limit: int = 50) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM evidence WHERE 1=1"
    params: list = []
    if experiment_id is not None:
        sql += " AND experiment_id=?"
        params.append(experiment_id)
    if plan_id is not None:
        sql += " AND plan_id=?"
        params.append(plan_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return [dict(r) for r in query(conn, sql, params)]


def get_evidence(conn: sqlite3.Connection, evidence_id: int) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM evidence WHERE id=?", (evidence_id,))
    return dict(row) if row else None
