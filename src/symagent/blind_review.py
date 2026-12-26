"""Two-Phase Immutable Blind Review & Zero-Import Verification Protocol.

Borrowed from CipherLab's ``review.py`` / ``review_report.py`` / ``zero_import``
design: keeps an independent reviewer's first-draft verdict strictly isolated
from the author's claim until the first draft is sealed with a SHA-256 hash.

Workflow:
1. ``start_review``: creates a blind review session with ``challenge_spec``
   (public to reviewer) and ``author_claim`` (sealed until Phase 2).
2. ``get_blind_brief``: returns ONLY the uncontaminated challenge brief.
3. ``submit_first_draft``: seals the reviewer's independent result & reasoning
   with ``first_draft_sha256`` (immutable — cannot be overwritten).
4. ``reconcile_review``: unseals ``author_claim``, computes field-level
   agreement/discrepancies, and seals a final auditable Markdown report.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Optional

from .db import jdump, jload, query, utcnow


def ensure_blind_review_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS blind_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            target_kind TEXT NOT NULL,
            target_id TEXT,
            reviewer TEXT NOT NULL,
            status TEXT NOT NULL,
            challenge_spec TEXT NOT NULL,
            challenge_sha256 TEXT NOT NULL,
            author_claim_json TEXT NOT NULL,
            first_draft_json TEXT,
            first_draft_reasoning TEXT,
            first_draft_sha256 TEXT,
            first_draft_at TEXT,
            discrepancies_json TEXT,
            final_verdict TEXT,
            resolution_note TEXT,
            final_report_md TEXT,
            final_report_sha256 TEXT,
            created_at TEXT NOT NULL,
            reconciled_at TEXT
        )
        """
    )
    conn.commit()


def _sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def start_review(
    conn: sqlite3.Connection,
    *,
    title: str,
    challenge_spec: str,
    author_claim: Dict[str, Any],
    target_kind: str = "experiment",
    target_id: str = "",
    reviewer: str = "verifier",
) -> Dict[str, Any]:
    """Open a new zero-import blind review session with sealed ``author_claim``."""
    ensure_blind_review_table(conn)
    clean_title = (title or "").strip()
    clean_spec = (challenge_spec or "").strip()
    if not clean_title or not clean_spec:
        raise ValueError("title and challenge_spec must be non-empty")
    if not isinstance(author_claim, dict) or not author_claim:
        raise ValueError("author_claim must be a non-empty JSON object")

    challenge_hash = hashlib.sha256(clean_spec.encode("utf-8")).hexdigest()
    now = utcnow()
    cur = conn.execute(
        "INSERT INTO blind_reviews (title, target_kind, target_id, reviewer, status, "
        "challenge_spec, challenge_sha256, author_claim_json, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            clean_title,
            str(target_kind or "experiment"),
            str(target_id or ""),
            str(reviewer or "verifier"),
            "awaiting_blind_draft",
            clean_spec,
            challenge_hash,
            jdump(author_claim),
            now,
        ),
    )
    conn.commit()
    return get_blind_brief(conn, int(cur.lastrowid))


def get_blind_brief(conn: sqlite3.Connection, review_id: int) -> Dict[str, Any]:
    """Return ONLY the zero-import challenge brief (never leaks sealed author_claim)."""
    ensure_blind_review_table(conn)
    rows = query(conn, "SELECT * FROM blind_reviews WHERE id=?", (int(review_id),))
    if not rows:
        raise ValueError(f"blind review #{review_id} not found")
    r = dict(rows[0])
    return {
        "id": r["id"],
        "title": r["title"],
        "target_kind": r["target_kind"],
        "target_id": r["target_id"],
        "reviewer": r["reviewer"],
        "status": r["status"],
        "challenge_spec": r["challenge_spec"],
        "challenge_sha256": r["challenge_sha256"],
        "author_claim_sealed": r["status"] == "awaiting_blind_draft",
        "created_at": r["created_at"],
    }


def submit_first_draft(
    conn: sqlite3.Connection,
    review_id: int,
    *,
    reviewer: str,
    independent_result: Dict[str, Any],
    reasoning: str,
) -> Dict[str, Any]:
    """Seal an immutable SHA-256 first draft from an independent blind reviewer."""
    ensure_blind_review_table(conn)
    rows = query(conn, "SELECT * FROM blind_reviews WHERE id=?", (int(review_id),))
    if not rows:
        raise ValueError(f"blind review #{review_id} not found")
    r = dict(rows[0])
    if r["first_draft_sha256"]:
        raise ValueError(f"blind review #{review_id} immutable first draft is already sealed")
    if not isinstance(independent_result, dict) or not independent_result:
        raise ValueError("independent_result must be a non-empty JSON object")
    if not (reasoning or "").strip():
        raise ValueError("reasoning must provide a verifiable basis")

    draft_payload = {
        "review_id": int(review_id),
        "challenge_sha256": r["challenge_sha256"],
        "reviewer": str(reviewer or r["reviewer"]),
        "independent_result": independent_result,
        "reasoning": reasoning.strip(),
    }
    draft_sha = _sha256_json(draft_payload)
    now = utcnow()
    conn.execute(
        "UPDATE blind_reviews SET reviewer=?, status=?, first_draft_json=?, "
        "first_draft_reasoning=?, first_draft_sha256=?, first_draft_at=? WHERE id=?",
        (
            draft_payload["reviewer"],
            "first_draft_sealed",
            jdump(independent_result),
            reasoning.strip(),
            draft_sha,
            now,
            int(review_id),
        ),
    )
    conn.commit()
    return {
        "id": int(review_id),
        "status": "first_draft_sealed",
        "reviewer": draft_payload["reviewer"],
        "first_draft_sha256": draft_sha,
        "first_draft_at": now,
    }


def reconcile_review(
    conn: sqlite3.Connection,
    review_id: int,
    *,
    lead: str = "lead",
    resolution_note: str = "",
) -> Dict[str, Any]:
    """Unseal author_claim after immutable first draft and compute discrepancy audit report."""
    ensure_blind_review_table(conn)
    rows = query(conn, "SELECT * FROM blind_reviews WHERE id=?", (int(review_id),))
    if not rows:
        raise ValueError(f"blind review #{review_id} not found")
    r = dict(rows[0])
    if not r["first_draft_sha256"]:
        raise ValueError(f"cannot reconcile blind review #{review_id} before immutable first draft is sealed")

    author_claim = jload(r["author_claim_json"], {})
    independent = jload(r["first_draft_json"], {})
    discrepancies: List[Dict[str, Any]] = []
    all_keys = sorted(set(author_claim.keys()) | set(independent.keys()))
    for k in all_keys:
        av = author_claim.get(k)
        iv = independent.get(k)
        if av != iv:
            discrepancies.append({"field": k, "author_value": av, "independent_value": iv})

    if not discrepancies:
        verdict = "confirmed"
    elif (resolution_note or "").strip():
        verdict = "resolved_with_note"
    else:
        verdict = "disputed"

    lines = [
        f"# 独立盲审对比报告 #{r['id']} · {r['title']}",
        "",
        f"- **盲审对象**：`{r['target_kind']}` `{r['target_id'] or '-'}`",
        f"- **挑战规范哈希**：`{r['challenge_sha256']}`",
        f"- **独立复核员**：`{r['reviewer']}`（首稿不可变哈希：`{r['first_draft_sha256']}`）",
        f"- **最终裁决**：**`{verdict}`**（共对比 {len(all_keys)} 项字段，差异 {len(discrepancies)} 项）",
        "",
        "## 1. 独立首稿结论（盲审隔离期提交）",
        f"- 依据：{r['first_draft_reasoning']}",
        "```json",
        json.dumps(independent, ensure_ascii=False, indent=2),
        "```",
        "",
        "## 2. 作者原声明（首稿封存后解封）",
        "```json",
        json.dumps(author_claim, ensure_ascii=False, indent=2),
        "```",
        "",
        "## 3. 字段差异核对",
    ]
    if not discrepancies:
        lines.append("- ✅ 全部声明字段与独立盲审首稿完全一致。")
    else:
        for d in discrepancies:
            lines.append(f"- ⚠️ 字段 `{d['field']}`：作者=`{d['author_value']}` vs 独立盲审=`{d['independent_value']}`")
    if (resolution_note or "").strip():
        lines.extend(["", f"## 4. 裁决说明（{lead}）", f"- {resolution_note.strip()}"])

    report_md = "\n".join(lines) + "\n"
    report_sha = hashlib.sha256(report_md.encode("utf-8")).hexdigest()
    now = utcnow()
    conn.execute(
        "UPDATE blind_reviews SET status=?, discrepancies_json=?, final_verdict=?, "
        "resolution_note=?, final_report_md=?, final_report_sha256=?, reconciled_at=? WHERE id=?",
        (
            "reconciled",
            jdump(discrepancies),
            verdict,
            (resolution_note or "").strip(),
            report_md,
            report_sha,
            now,
            int(review_id),
        ),
    )
    conn.commit()
    return get_review(conn, int(review_id))


def get_review(conn: sqlite3.Connection, review_id: int) -> Optional[Dict[str, Any]]:
    ensure_blind_review_table(conn)
    rows = query(conn, "SELECT * FROM blind_reviews WHERE id=?", (int(review_id),))
    if not rows:
        return None
    r = dict(rows[0])
    # Respect blind isolation until first draft is sealed
    sealed = r["status"] == "awaiting_blind_draft"
    r["author_claim"] = None if sealed else jload(r["author_claim_json"], {})
    r["first_draft"] = jload(r["first_draft_json"], None)
    r["discrepancies"] = jload(r["discrepancies_json"], [])
    r["author_claim_sealed"] = sealed
    return r


def list_reviews(conn: sqlite3.Connection, limit: int = 30) -> List[Dict[str, Any]]:
    ensure_blind_review_table(conn)
    rows = query(conn, "SELECT id FROM blind_reviews ORDER BY id DESC LIMIT ?", (int(limit),))
    out: List[Dict[str, Any]] = []
    for row in rows:
        item = get_review(conn, int(row["id"]))
        if item:
            out.append(item)
    return out
