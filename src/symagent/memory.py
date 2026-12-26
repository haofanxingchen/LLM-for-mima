"""Persistent research memory distilled from experiments, plans and campaigns.

The experiment/evidence tables are the immutable audit log.  This module adds a
small, editable retrieval layer on top:

- ``result``   : a reusable finding (best round/probability, claim boundary);
- ``lesson``   : why an attempt failed/partial/succeeded, and what to change;
- ``decision`` : a campaign reflection or human decision.

The LLM context builder retrieves only active memories relevant to the target
cipher/method, which avoids re-discovering the same budget/parameter mistakes.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

from .db import jload, query, query_one, utcnow

KINDS = ("result", "lesson", "decision", "gap", "claim")
STATUSES = ("active", "retired", "superseded")
# Baseline verification experiments are not cryptanalytic lessons; they should
# never flood research memory with "vector-verify" failures/lessons.
BASELINE_METHODS = {"vector-verify", "component-check"}


def _decode(row: Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    try:
        item["tags"] = json.loads(item.get("tags") or "[]")
    except (TypeError, ValueError):
        item["tags"] = []
    return item


def add(conn: sqlite3.Connection, kind: str, title: str, body: str = "",
        cipher_slug: Optional[str] = None, method: Optional[str] = None,
        source_kind: Optional[str] = None, source_id: Optional[str] = None,
        confidence: float = 0.6, tags: Optional[Iterable[str]] = None,
        status: str = "active") -> Dict[str, Any]:
    """Insert or update a memory record (idempotent for the same source)."""
    kind = kind if kind in KINDS else "lesson"
    status = status if status in STATUSES else "active"
    title = " ".join(str(title or "").split())[:200]
    if not title:
        raise ValueError("memory title is required")
    payload = (
        kind,
        (cipher_slug or "").lower() or None,
        (method or "").lower() or None,
        title,
        str(body or "")[:8000],
        status,
        float(confidence),
        source_kind,
        None if source_id is None else str(source_id),
        json.dumps(list(tags or []), ensure_ascii=False),
    )
    if source_kind and source_id is not None:
        # A source can change category (e.g. lesson -> result after a repair);
        # keep only the newest interpretation rather than accumulating both.
        conn.execute(
            "UPDATE research_memory SET status='retired', updated_at=CURRENT_TIMESTAMP "
            "WHERE source_kind=? AND source_id=? AND kind<>?",
            (source_kind, str(source_id), kind),
        )
        # Do not resurrect a memory a human explicitly retired.  The body can
        # still be refreshed, but its visibility stays under human control.
        existing = query_one(
            conn,
            "SELECT status FROM research_memory WHERE kind=? AND source_kind=? AND source_id=?",
            (kind, source_kind, str(source_id)),
        )
        if existing and existing["status"] == "retired" and status == "active":
            status = "retired"
        conn.execute(
            "INSERT INTO research_memory "
            "(kind,cipher_slug,method,title,body,status,confidence,source_kind,source_id,tags) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(kind,source_kind,source_id) DO UPDATE SET "
            "cipher_slug=excluded.cipher_slug, method=excluded.method, title=excluded.title, "
            "body=excluded.body, status=excluded.status, confidence=excluded.confidence, "
            "tags=excluded.tags, updated_at=CURRENT_TIMESTAMP",
            payload,
        )
    else:
        existing = query_one(
            conn,
            "SELECT id FROM research_memory WHERE kind=? AND title=? AND "
            "COALESCE(cipher_slug,'')=COALESCE(?,'') AND COALESCE(method,'')=COALESCE(?,'')",
            (kind, title, cipher_slug, method),
        )
        if existing:
            conn.execute(
                "UPDATE research_memory SET body=?, status=?, confidence=?, tags=?, "
                "updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (str(body or "")[:8000], status, float(confidence),
                 json.dumps(list(tags or []), ensure_ascii=False), existing["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO research_memory "
                "(kind,cipher_slug,method,title,body,status,confidence,source_kind,source_id,tags) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                payload,
            )
    conn.commit()
    row = query_one(
        conn,
        "SELECT * FROM research_memory WHERE kind=? AND title=? ORDER BY id DESC LIMIT 1",
        (kind, title),
    )
    return _decode(dict(row)) if row else {}


def list_memory(conn: sqlite3.Connection, cipher: Optional[str] = None,
                method: Optional[str] = None, kind: Optional[str] = None,
                status: str = "active", limit: int = 50) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM research_memory WHERE 1=1"
    params: list = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if cipher:
        sql += " AND cipher_slug=?"
        params.append(cipher.lower())
    if method:
        sql += " AND method=?"
        params.append(method.lower())
    if kind:
        sql += " AND kind=?"
        params.append(kind)
    sql += " ORDER BY confidence DESC, updated_at DESC, id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [_decode(dict(r)) for r in query(conn, sql, params)]


def relevant(conn: sqlite3.Connection, cipher: Optional[str] = None,
             method: Optional[str] = None, limit: int = 8) -> List[Dict[str, Any]]:
    """Return active memories, preferring exact cipher/method matches."""
    cipher = (cipher or "").lower() or None
    method = (method or "").lower() or None
    sql = (
        "SELECT *, "
        "CASE WHEN ? IS NOT NULL AND cipher_slug=? THEN 2 ELSE 0 END AS cipher_hit, "
        "CASE WHEN ? IS NOT NULL AND method=? THEN 1 ELSE 0 END AS method_hit "
        "FROM research_memory WHERE status='active'"
    )
    params: list = [cipher, cipher, method, method]
    if cipher:
        sql += " AND (cipher_slug=? OR cipher_slug IS NULL)"
        params.append(cipher)
    sql += " ORDER BY cipher_hit DESC, method_hit DESC, confidence DESC, updated_at DESC LIMIT ?"
    params.append(max(1, int(limit)))
    rows = []
    for row in query(conn, sql, params):
        item = _decode(dict(row))
        item.pop("cipher_hit", None)
        item.pop("method_hit", None)
        rows.append(item)
    return rows


def retire(conn: sqlite3.Connection, ident: int, reason: str = "") -> Dict[str, Any]:
    row = query_one(conn, "SELECT * FROM research_memory WHERE id=?", (int(ident),))
    if not row:
        raise ValueError(f"memory not found: {ident}")
    conn.execute(
        "UPDATE research_memory SET status='retired', updated_at=CURRENT_TIMESTAMP, "
        "body=COALESCE(body,'') || ? WHERE id=?",
        (f"\n[retired] {reason}".rstrip(), int(ident)),
    )
    conn.commit()
    return _decode(dict(query_one(conn, "SELECT * FROM research_memory WHERE id=?", (int(ident),))))


def _experiment_memory(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    status = str(item.get("status") or "")
    if status == "running":
        return None
    best = jload(item.get("best_result_json"), {}) or {}
    benchmark = jload(item.get("benchmark_json"), {}) or {}
    cipher = str(item.get("cipher_slug") or "").lower() or None
    method = str(item.get("method") or "").lower() or None
    if method in BASELINE_METHODS:
        return None
    rounds = best.get("rounds") or item.get("target_rounds")
    probability = best.get("probability_log2")
    if probability is None:
        probability = best.get("best_log2")
    lower = best.get("log2_lower_bound")
    gap = best.get("gap_log2")
    active = best.get("active_sboxes")
    is_hull = "hull" in str(method or "")
    verified = bool(
        best.get("verified")
        or (best.get("verification") or {}).get("ok")
        or (is_hull and best.get("ok") and int(best.get("trail_count") or 0) >= 1)
    )
    verdict = benchmark.get("verdict")
    exp_id = str(item.get("id"))

    tags = [status]
    if method:
        tags.append(method)
    if verdict:
        tags.append(str(verdict))

    if status in ("completed", "done") and best:
        title = f"{cipher}/{method} {rounds or '?'} 轮"
        if probability is not None:
            title += f"：2^({probability})"
        elif lower is not None:
            title += f"：下界 2^({lower})"
        body_parts = [
            f"实验 #{exp_id}（{item.get('slug')}）状态={status}。",
            f"最佳轮数={rounds}，活跃 S 盒/AND={active}，"
            f"probability_log2={probability}，lower_bound={lower}，gap={gap}。",
            f"独立复核={'通过' if verified else '未通过/缺失'}。",
        ]
        if verdict:
            body_parts.append(
                f"基准对比：{verdict}（公开最佳 {benchmark.get('best_known_rounds')} 轮）。"
            )
        if verdict == "candidate_new":
            body_parts.append("边界：只说明平台搜索轮数超过本地已核验基准；仍需 novelty 扫描和独立复现，不能直接写“首次/新颖”。")
        elif verdict == "within_benchmark":
            body_parts.append("边界：这是复现/基线结果，不能包装成新攻击。")
        body_parts.append("下一步：若结果有复用价值，优先检查端点/参数或换方法；不要重复同一配置。")
        return {
            "kind": "result" if verified else "lesson",
            "title": title,
            "body": "\n".join(body_parts),
            "confidence": 0.9 if verified else 0.5,
            "tags": tags,
        }

    if status == "partial":
        title = f"{cipher}/{method} 预算截断（partial）"
        body = (
            f"实验 #{exp_id} 只完成部分轮次，目标 {item.get('target_rounds')} 轮。"
            "partial 不等于成功。\n"
            "下次：提高单轮 timeout、总预算或改用更快引擎；先固定小轮数确认模型/参数，再扩展。"
        )
        return {"kind": "lesson", "title": title, "body": body,
                "confidence": 0.7, "tags": tags + ["budget"]}

    if status in ("failed", "abandoned", "error"):
        title = f"{cipher}/{method} 失败/中断"
        body = (
            f"实验 #{exp_id} 状态={status}，目标 {item.get('target_rounds')} 轮。\n"
            f"notes: {item.get('notes') or '-'}\n"
            "下次：先读 events/日志判断是模型、参数、预算还是求解器问题；不要盲目重跑同一配置。"
        )
        return {"kind": "lesson", "title": title, "body": body,
                "confidence": 0.7, "tags": tags + ["failure"]}
    return None


def sync_experiments(conn: sqlite3.Connection, limit: int = 500) -> Dict[str, Any]:
    rows = query(conn, "SELECT * FROM experiments ORDER BY id DESC LIMIT ?", (max(1, int(limit)),))
    added = 0
    skipped = 0
    for row in rows:
        item = dict(row)
        memory = _experiment_memory(item)
        if not memory:
            skipped += 1
            # Self-heal baseline rows that older syncs may have turned into
            # noise memories (e.g. "aes/vector-verify ? 轮" lessons).
            if str(item.get("method") or "").lower() in BASELINE_METHODS:
                conn.execute(
                    "UPDATE research_memory SET status='retired', updated_at=CURRENT_TIMESTAMP "
                    "WHERE source_kind='experiment' AND source_id=? AND status='active'",
                    (str(item["id"]),),
                )
                conn.commit()
            continue
        add(
            conn,
            memory["kind"],
            memory["title"],
            memory["body"],
            cipher_slug=item.get("cipher_slug"),
            method=item.get("method"),
            source_kind="experiment",
            source_id=str(item["id"]),
            confidence=memory["confidence"],
            tags=memory["tags"],
        )
        added += 1
    return {"scanned": len(rows), "upserted": added, "skipped": skipped}


def sync_plans(conn: sqlite3.Connection, limit: int = 300) -> Dict[str, Any]:
    rows = query(
        conn,
        "SELECT * FROM plans WHERE status IN ('failed','blocked','rejected') "
        "ORDER BY id DESC LIMIT ?",
        (max(1, int(limit)),),
    )
    added = 0
    for row in rows:
        item = dict(row)
        spec = jload(item.get("spec_json"), {}) or {}
        cipher = str(spec.get("cipher") or "").lower() or None
        title = f"计划失败教训：{item.get('title')}"
        body = (
            f"计划 #{item['id']} 状态={item.get('status')}，kind={item.get('kind')}。\n"
            f"notes: {item.get('notes') or '-'}\n"
            if item.get("notes") else
            f"计划 #{item['id']} 状态={item.get('status')}，kind={item.get('kind')}。\n"
        )
        body += (
            "下次：先检查 spec 字段/能力矩阵/证据合同是否满足，再重新生成；"
            "不要把失败计划改写成 done。"
        )
        add(
            conn,
            "lesson",
            title,
            body,
            cipher_slug=cipher,
            method=str(spec.get("method") or "").lower() or None,
            source_kind="plan",
            source_id=str(item["id"]),
            confidence=0.65,
            tags=["plan", str(item.get("status"))],
        )
        added += 1
    return {"upserted": added}


def record_campaign_decision(conn: sqlite3.Connection, campaign_slug: str,
                             reflection: Optional[Dict[str, Any]],
                             plan_id: Optional[int] = None) -> Optional[Dict[str, Any]]:
    if not reflection:
        return None
    decision = str(reflection.get("decision") or "unknown")
    assessment = str(reflection.get("assessment") or "").strip()
    novelty = str(reflection.get("novelty") or "").strip()
    next_step = reflection.get("next_step")
    title = f"campaign {campaign_slug}：{decision}"
    body_parts = [f"评估：{assessment or '-'}", f"新颖性边界：{novelty or '-'}"]
    if next_step:
        body_parts.append(f"下一步：{next_step.get('title') or next_step.get('kind')}")
    body_parts.append("只记录 LLM 的判断；任何结论仍需实验/证据/人工复核。")
    return add(
        conn,
        "decision",
        title,
        "\n".join(body_parts),
        source_kind="campaign",
        source_id=f"{campaign_slug}:{plan_id or 'na'}",
        confidence=0.6,
        tags=["campaign", decision],
    )


def stats(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = query(
        conn,
        "SELECT kind, status, COUNT(*) AS n FROM research_memory GROUP BY kind, status",
    )
    out: Dict[str, Any] = {"total": 0, "by_kind": {}, "by_status": {}}
    for row in rows:
        item = dict(row)
        out["total"] += int(item["n"])
        out["by_kind"][item["kind"]] = out["by_kind"].get(item["kind"], 0) + int(item["n"])
        out["by_status"][item["status"]] = out["by_status"].get(item["status"], 0) + int(item["n"])
    return out


def markdown(rows: List[Dict[str, Any]], title: str = "研究记忆") -> str:
    lines = [f"# {title}", ""]
    if not rows:
        lines.append("暂无记忆。运行 `symagent memory-sync` 从实验/计划中提炼。")
        return "\n".join(lines)
    for item in rows:
        lines.append(f"## #{item['id']} [{item['kind']}] {item['title']}")
        lines.append("")
        lines.append(f"- 算法/方法：{item.get('cipher_slug') or '-'} / {item.get('method') or '-'}")
        lines.append(f"- 置信度：{item.get('confidence')}；来源：{item.get('source_kind')}:{item.get('source_id')}")
        lines.append("")
        lines.append(str(item.get("body") or ""))
        lines.append("")
    return "\n".join(lines)
