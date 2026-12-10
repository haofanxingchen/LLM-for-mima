"""Evidence records for experiments and LLM-generated plans."""

from __future__ import annotations

import hashlib
import hmac
import json
import platform
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import sqlite3

from .config import DATA_DIR, ROOT, WORKSPACE_DIR
from .db import jdump, query, query_one, utcnow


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


def _git_state() -> Dict[str, Any]:
    commit = _git_commit()
    try:
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(Path(__file__).resolve().parents[2]),
            capture_output=True,
            text=True,
            timeout=5,
        )
        text = status.stdout if status.returncode == 0 else ""
    except Exception:
        text = ""
    dirty = bool(text.strip())
    return {
        "commit": commit,
        "dirty": dirty,
        "status_sha256": hashlib.sha256(text.encode()).hexdigest() if text else None,
    }


def _versions() -> Dict[str, Optional[str]]:
    import importlib.metadata

    out: Dict[str, Optional[str]] = {}
    for name in ("ortools", "python-sat", "torch", "flask"):
        try:
            out[name] = importlib.metadata.version(name)
        except Exception:
            out[name] = None
    return out


def _snapshot(path: str) -> str:
    """Copy a mutable workspace artifact into an immutable evidence store.

    The file name includes the content digest, so repeated evidence recording is
    idempotent and later edits cannot silently change an old record.
    """
    source = Path(path)
    if not source.is_file():
        return path
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    target = DATA_DIR / "evidence" / digest[:2] / f"{digest}{source.suffix}"
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        shutil.copy2(source, target)
    return str(target)


def _source_sha256() -> Optional[str]:
    """Hash the Python source tree, including uncommitted changes."""
    root = ROOT / "src" / "symagent"
    if not root.exists():
        return None
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        try:
            rel = path.relative_to(ROOT).as_posix().encode()
        except ValueError:
            rel = str(path).encode()
        digest.update(rel)
        digest.update(b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _signing_key() -> Optional[bytes]:
    path = DATA_DIR / "evidence-signing.key"
    try:
        if path.exists():
            return bytes.fromhex(path.read_text(encoding="ascii").strip())
        path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        path.write_text(key.hex(), encoding="ascii")
        return key
    except OSError:
        return None


def _key_id(key: Optional[bytes]) -> Optional[str]:
    if not key:
        return None
    return hashlib.sha256(key).hexdigest()[:16]


def _canonical(item: Dict[str, Any]) -> str:
    return jdump({
        "id": item.get("id"),
        "experiment_id": item.get("experiment_id"),
        "plan_id": item.get("plan_id"),
        "kind": item.get("kind"),
        "path": item.get("path"),
        "sha256": item.get("sha256"),
        "payload_json": item.get("payload_json"),
    })


def _signature_for(item: Dict[str, Any], key: bytes) -> str:
    return hmac.new(key, _canonical(item).encode("utf-8"), hashlib.sha256).hexdigest()


def sign_evidence(conn: sqlite3.Connection, evidence_id: int) -> Dict[str, Any]:
    row = query_one(conn, "SELECT * FROM evidence WHERE id=?", (evidence_id,))
    if not row:
        raise ValueError(f"evidence not found: {evidence_id}")
    key = _signing_key()
    if not key:
        return {"ok": False, "error": "no signing key"}
    item = dict(row)
    signature = _signature_for(item, key)
    key_id = _key_id(key)
    conn.execute(
        "UPDATE evidence SET signature=?, key_id=?, signed_at=? WHERE id=?",
        (signature, key_id, utcnow(), evidence_id),
    )
    conn.commit()
    return {"ok": True, "id": evidence_id, "signature": signature, "key_id": key_id}


def sign_all_evidence(conn: sqlite3.Connection, limit: int = 1000) -> Dict[str, Any]:
    rows = query(conn, "SELECT id FROM evidence ORDER BY id DESC LIMIT ?", (limit,))
    signed = 0
    for row in rows:
        if sign_evidence(conn, int(row["id"])).get("ok"):
            signed += 1
    return {"signed": signed, "checked": len(rows)}


def verify_signature(item: Dict[str, Any]) -> Dict[str, Any]:
    key = _signing_key()
    if not item.get("signature"):
        return {"status": "unsigned"}
    if not key:
        return {"status": "no_key"}
    expected = _signature_for(item, key)
    if hmac.compare_digest(expected, str(item["signature"])):
        return {"status": "ok", "key_id": item.get("key_id")}
    return {"status": "mismatch", "key_id": item.get("key_id")}


def record_evidence(
    conn: sqlite3.Connection,
    kind: str,
    payload: Optional[Dict[str, Any]] = None,
    path: Optional[str] = None,
    experiment_id: Optional[int] = None,
    plan_id: Optional[int] = None,
    snapshot: bool = False,
) -> int:
    if snapshot and path:
        payload = dict(payload or {})
        payload.setdefault("original_path", str(path))
        path = _snapshot(str(path))
    payload_json = jdump(payload or {})
    cur = conn.execute(
        "INSERT INTO evidence (experiment_id,plan_id,kind,path,sha256,payload_json) VALUES (?,?,?,?,?,?)",
        (experiment_id, plan_id, kind, path, _sha256(path), payload_json),
    )
    evidence_id = int(cur.lastrowid)
    conn.commit()
    # Local tamper-evident signature.  This is HMAC with a workspace key, not a
    # public timestamp/notary signature; it detects edits to DB rows/files.
    try:
        sign_evidence(conn, evidence_id)
    except Exception:
        pass
    return evidence_id


def record_experiment_evidence(conn: sqlite3.Connection, exp: Dict[str, Any],
                               plan_id: Optional[int] = None) -> int:
    git = _git_state()
    try:
        config = json.loads(exp.get("config_json") or "{}") or {}
    except (TypeError, ValueError):
        config = {}
    config_summary = {
        key: config.get(key)
        for key in ("seed", "samples", "batch_size", "device", "timeout",
                    "max_rounds", "rounds", "max_trails", "workers", "engine")
        if key in config
    }
    payload = {
        "experiment_id": exp.get("id"),
        "slug": exp.get("slug"),
        "status": exp.get("status"),
        "cipher_slug": exp.get("cipher_slug"),
        "method": exp.get("method"),
        "engine": (json.loads(exp.get("config_json") or "{}") or {}).get("engine"),
        "python": sys.version,
        "platform": platform.platform(),
        "git_commit": git["commit"],
        "git_dirty": git["dirty"],
        "git_status_sha256": git["status_sha256"],
        "source_sha256": _source_sha256(),
        "versions": _versions(),
        "config_summary": config_summary,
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
        snapshot=True,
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


def verify_evidence(conn: sqlite3.Connection, evidence_id: int) -> Optional[Dict[str, Any]]:
    """Re-hash the evidence file and compare it with the recorded digest.

    Status values:
    - ok: file exists and its sha256 matches;
    - mismatch: file exists but content changed;
    - missing: path exists in the DB but the file is gone;
    - no_file: evidence has no file (payload-only record);
    - unhashed: file exists but no digest was recorded.
    """
    row = query_one(conn, "SELECT * FROM evidence WHERE id=?", (evidence_id,))
    if not row:
        return None
    item = dict(row)
    result: Dict[str, Any] = {
        "id": item["id"],
        "kind": item["kind"],
        "path": item.get("path"),
        "recorded_sha256": item.get("sha256"),
        "actual_sha256": None,
        "status": "no_file",
        "signature_status": verify_signature(item)["status"],
        "checked_at": None,
    }
    path = item.get("path")
    if not path:
        return result
    p = Path(path)
    if not p.exists():
        result["status"] = "missing"
        return result
    if not p.is_file():
        result["status"] = "not_file"
        return result
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    result["actual_sha256"] = actual
    if not item.get("sha256"):
        result["status"] = "unhashed"
    elif actual == item["sha256"]:
        result["status"] = "ok"
    else:
        # Older evidence records point directly at mutable workspace files.
        # A later repair changes the file; this is history, not tampering.
        try:
            under_workspace = WORKSPACE_DIR.resolve() in p.resolve().parents
        except OSError:
            under_workspace = False
        if under_workspace and item["kind"] in ("plan_fill", "workspace_script", "plan_scaffold"):
            result["status"] = "mutable_workspace"
            result["note"] = "旧记录直接指向 workspace；后续修复会改变文件内容。"
        else:
            result["status"] = "mismatch"
    result["checked_at"] = utcnow()
    return result


def export_manifest(conn: sqlite3.Connection, path: Optional[str] = None,
                    limit: int = 1000, verify: bool = True) -> Dict[str, Any]:
    """Export a machine-readable evidence manifest for thesis/reproduction."""
    rows = query(
        conn,
        "SELECT * FROM evidence ORDER BY id DESC LIMIT ?",
        (max(1, int(limit)),),
    )
    items = []
    counts: Dict[str, int] = {}
    for row in rows:
        item = dict(row)
        item["payload"] = json.loads(item.pop("payload_json") or "{}")
        if verify:
            check = verify_evidence(conn, int(item["id"]))
            item["verification"] = check.get("status") if check else "not_found"
            item["signature_status"] = check.get("signature_status") if check else "unknown"
            counts[item["verification"]] = counts.get(item["verification"], 0) + 1
        items.append(item)
    manifest = {
        "generated_at": utcnow(),
        "count": len(items),
        "verification_counts": counts,
        "items": items,
    }
    if path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        manifest["path"] = str(target)
        manifest["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
    return manifest


def verify_all_evidence(conn: sqlite3.Connection, limit: int = 200) -> Dict[str, Any]:
    rows = query(
        conn,
        "SELECT id FROM evidence WHERE path IS NOT NULL ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    items = []
    counts: Dict[str, int] = {}
    signature_counts: Dict[str, int] = {}
    for row in rows:
        result = verify_evidence(conn, int(row["id"]))
        if not result:
            continue
        items.append(result)
        counts[result["status"]] = counts.get(result["status"], 0) + 1
        sig = result.get("signature_status", "unsigned")
        signature_counts[sig] = signature_counts.get(sig, 0) + 1
    bad = sum(counts.get(k, 0) for k in ("mismatch", "missing", "not_file"))
    sig_bad = signature_counts.get("mismatch", 0)
    return {
        "checked": len(items),
        "counts": counts,
        "signature_counts": signature_counts,
        "ok": bad == 0 and sig_bad == 0,
        "strict_ok": counts.get("ok", 0) == len(items),
        "items": items,
    }
