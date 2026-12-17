"""Pinned-oracle receipts and independent review gate for fixed challenges."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import DATA_DIR, ROOT
from .db import jdump, jload, query, query_one, utcnow

CHALLENGE_DIR = ROOT / "configs" / "challenges"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def list_challenges() -> List[Dict[str, Any]]:
    rows = []
    if not CHALLENGE_DIR.exists():
        return rows
    for path in sorted(CHALLENGE_DIR.glob("*.json")):
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        item["_path"] = str(path)
        rows.append(item)
    return rows


def get_challenge(challenge_id: str) -> Optional[Dict[str, Any]]:
    for item in list_challenges():
        if item.get("challenge_id") == challenge_id:
            return item
    path = Path(challenge_id)
    if path.is_file():
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            item["_path"] = str(path)
            return item
        except Exception:
            return None
    return None


def challenge_status(challenge: Dict[str, Any]) -> Dict[str, Any]:
    script = ROOT / str(challenge.get("oracle_script") or "")
    expected = str(challenge.get("oracle_sha256") or "")
    actual = _sha256_file(script) if script.is_file() else None
    return {
        "ok": bool(actual and expected and actual == expected),
        "script_exists": script.is_file(),
        "script_path": str(script),
        "expected_sha256": expected,
        "actual_sha256": actual,
    }


def _run_oracle(challenge: Dict[str, Any], witness: Dict[str, Any],
                timeout: float = 30.0) -> Dict[str, Any]:
    status = challenge_status(challenge)
    if not status["script_exists"]:
        return {"passed": False, "mismatches": ["oracle_script_missing"]}
    if not status["ok"]:
        return {"passed": False, "mismatches": ["oracle_sha256_mismatch"],
                "oracle_sha256": status["actual_sha256"]}
    script = Path(status["script_path"])
    payload = {
        "target": {
            "challenge_id": challenge.get("challenge_id"),
            "parameters": challenge.get("oracle_parameters") or {},
        },
        "witness": witness,
    }
    env = os.environ.copy()
    src = str(ROOT / "src")
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(script)],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True, text=True, timeout=max(1.0, float(timeout)),
            cwd=str(ROOT), env=env,
        )
    except subprocess.TimeoutExpired:
        return {"passed": False, "mismatches": ["oracle_timeout"]}
    if proc.returncode != 0:
        return {"passed": False, "mismatches": [f"oracle_exit_{proc.returncode}"],
                "stderr": proc.stderr[-1000:]}
    raw = (proc.stdout or "").strip()
    try:
        data = json.loads(raw)
    except Exception:
        try:
            data = json.loads(raw.splitlines()[-1])
        except Exception:
            return {"passed": False, "mismatches": ["oracle_non_json"],
                    "stdout": raw[-1000:]}
    if not isinstance(data, dict) or not isinstance(data.get("passed"), bool):
        return {"passed": False, "mismatches": ["oracle_bad_output"]}
    return data


def verify_oracle(
    conn: sqlite3.Connection,
    challenge_id: str,
    witness: Dict[str, Any],
    *,
    session_id: Optional[int] = None,
    author: str = "agent",
    timeout: float = 30.0,
) -> Dict[str, Any]:
    challenge = get_challenge(challenge_id)
    if not challenge:
        return {"ok": False, "error": f"challenge not found: {challenge_id}"}
    if not isinstance(witness, dict) or not witness:
        return {"ok": False, "error": "witness must be a non-empty object"}
    result = _run_oracle(challenge, witness, timeout=timeout)
    status = challenge_status(challenge)
    witness_hash = hashlib.sha256(_canonical(witness).encode("utf-8")).hexdigest()
    prev = query_one(conn, "SELECT receipt_hash FROM oracle_receipts ORDER BY id DESC LIMIT 1")
    prev_hash = prev["receipt_hash"] if prev else "GENESIS"
    body = {
        "challenge_id": challenge.get("challenge_id"),
        "witness_hash": witness_hash,
        "status": "passed" if result.get("passed") else "failed",
        "oracle_sha256": status.get("actual_sha256"),
        "prev": prev_hash,
    }
    receipt_hash = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO oracle_receipts (challenge_id,session_id,author,witness_json,witness_hash,"
        "oracle_sha256,status,result_json,receipt_hash,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            str(challenge.get("challenge_id")), session_id, author,
            jdump(witness), witness_hash, status.get("actual_sha256"),
            body["status"], jdump(result), receipt_hash, utcnow(),
        ),
    )
    conn.commit()
    return {
        "ok": bool(result.get("passed")),
        "receipt_id": int(cur.lastrowid),
        "challenge_id": challenge.get("challenge_id"),
        "status": body["status"],
        "witness_hash": witness_hash,
        "oracle_sha256": status.get("actual_sha256"),
        "receipt_hash": receipt_hash,
        "result": result,
    }


def latest_passed_receipt(conn: sqlite3.Connection, challenge_id: str) -> Optional[Dict[str, Any]]:
    row = query_one(
        conn,
        "SELECT * FROM oracle_receipts WHERE challenge_id=? AND status='passed' ORDER BY id DESC LIMIT 1",
        (str(challenge_id),),
    )
    if not row:
        return None
    item = dict(row)
    item["witness"] = jload(item.get("witness_json"), {})
    item["result"] = jload(item.get("result_json"), {})
    return item


def submit_review(
    conn: sqlite3.Connection,
    challenge_id: str,
    witness: Dict[str, Any],
    reasoning: str,
    *,
    session_id: Optional[int] = None,
    reviewer: str = "blind",
) -> Dict[str, Any]:
    if not isinstance(reasoning, str) or not reasoning.strip():
        return {"ok": False, "error": "reasoning is required"}
    challenge = get_challenge(challenge_id)
    if not challenge:
        return {"ok": False, "error": f"challenge not found: {challenge_id}"}
    witness_hash = hashlib.sha256(_canonical(witness).encode("utf-8")).hexdigest()
    receipt = latest_passed_receipt(conn, challenge_id)
    if not receipt:
        return {"ok": False, "error": "no passed oracle receipt yet"}
    status = "approved" if receipt["witness_hash"] == witness_hash else "disputed"
    cur = conn.execute(
        "INSERT INTO independent_reviews (challenge_id,session_id,reviewer,witness_json,"
        "witness_hash,status,reasoning,created_at) VALUES (?,?,?,?,?,?,?,?)",
        (
            str(challenge_id), session_id, reviewer, jdump(witness), witness_hash,
            status, reasoning.strip()[:4000], utcnow(),
        ),
    )
    conn.commit()
    return {
        "ok": status == "approved",
        "review_id": int(cur.lastrowid),
        "challenge_id": challenge_id,
        "status": status,
        "witness_hash": witness_hash,
        "matches_receipt": receipt["witness_hash"] == witness_hash,
    }


def gate_status(conn: sqlite3.Connection, challenge_id: str) -> Dict[str, Any]:
    challenge = get_challenge(challenge_id)
    if not challenge:
        return {"ok": False, "reason": "challenge_not_found"}
    receipt = latest_passed_receipt(conn, str(challenge.get("challenge_id")))
    if not receipt:
        return {"ok": False, "reason": "no_passed_oracle_receipt"}
    require_review = bool(challenge.get("require_independent_review", False))
    review_row = query_one(
        conn,
        "SELECT * FROM independent_reviews WHERE challenge_id=? AND witness_hash=? AND status='approved' "
        "ORDER BY id DESC LIMIT 1",
        (str(challenge.get("challenge_id")), receipt["witness_hash"]),
    )
    review = dict(review_row) if review_row else None
    if require_review and not review:
        return {
            "ok": False, "reason": "independent_review_missing",
            "receipt_id": int(receipt["id"]),
            "receipt_hash": receipt["receipt_hash"],
        }
    return {
        "ok": True,
        "challenge_id": challenge.get("challenge_id"),
        "receipt_id": int(receipt["id"]),
        "receipt_hash": receipt["receipt_hash"],
        "oracle_sha256": receipt["oracle_sha256"],
        "witness": receipt["witness"],
        "witness_hash": receipt["witness_hash"],
        "review_id": int(review["id"]) if review else None,
        "reviewer": review.get("reviewer") if review else None,
        "require_independent_review": require_review,
    }


def archive_report(conn: sqlite3.Connection, challenge_id: str, out_path: Optional[str] = None) -> Dict[str, Any]:
    challenge = get_challenge(challenge_id)
    if not challenge:
        return {"ok": False, "error": f"challenge not found: {challenge_id}"}
    gate = gate_status(conn, str(challenge.get("challenge_id")))
    if not gate.get("ok"):
        return {"ok": False, "error": "review gate not passed", "gate": gate}
    target = Path(out_path) if out_path else (
        DATA_DIR / "reports" / f"challenge-{challenge.get('challenge_id')}.md"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# Challenge verified report: {challenge.get('title') or challenge.get('challenge_id')}",
        "",
        f"- challenge_id: `{challenge.get('challenge_id')}`",
        f"- oracle_script: `{challenge.get('oracle_script')}`",
        f"- oracle_sha256: `{gate.get('oracle_sha256')}`",
        f"- receipt_id: `{gate.get('receipt_id')}`",
        f"- receipt_hash: `{gate.get('receipt_hash')}`",
        f"- witness_hash: `{gate.get('witness_hash')}`",
        f"- review_id: `{gate.get('review_id')}`",
        "",
        "## Witness",
        "```json",
        json.dumps(gate.get("witness"), ensure_ascii=False, indent=2, sort_keys=True),
        "```",
        "",
        "## Specification",
        str(challenge.get("specification_markdown") or ""),
        "",
    ]
    target.write_text("\n".join(lines), encoding="utf-8")
    return {"ok": True, "report_path": str(target), "gate": gate}
