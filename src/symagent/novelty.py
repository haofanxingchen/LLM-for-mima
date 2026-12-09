"""Novelty-risk scans for one experiment.

This module never claims that a result is novel.  It combines:
- local KB attack records (same cipher/method);
- recent ePrint/OpenAlex/Crossref/arXiv/DBLP hits;
and labels the result high/medium/low/unknown risk of duplication.  The output
is a review aid, not a novelty proof.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from . import evidence, literature
from .db import query_one
from .research import pipeline

SOURCES = {
    "eprint": literature.search_eprint,
    "openalex": literature.search_openalex,
    "crossref": literature.search_crossref,
    "arxiv": literature.search_arxiv,
    "dblp": literature.search_dblp,
}


def _method_terms(method: str) -> str:
    return {
        "differential-hull": "differential hull",
        "linear-hull": "linear hull",
        "sample": "differential",
    }.get(method, method.replace("-", " "))


def _local_benchmark(conn: sqlite3.Connection, cipher: str, method: str) -> Dict[str, Any]:
    attack_type = method
    if method.endswith("-hull"):
        attack_type = method[:-5]
    if method == "sample":
        attack_type = "differential"
    row = query_one(
        conn,
        "SELECT MAX(COALESCE(distinguisher_rounds, rounds_broken)) AS best, "
        "COUNT(*) AS n FROM attacks WHERE cipher_slug=? AND attack_type=? AND verified=1",
        (cipher, attack_type),
    )
    return {
        "attack_type": attack_type,
        "best_known_rounds": row["best"] if row and row["best"] is not None else None,
        "verified_records": int(row["n"]) if row and row["n"] is not None else 0,
    }


def _online_hits(cipher: str, method: str, since: str, limit: int) -> Dict[str, Any]:
    terms = _method_terms(method)
    queries = [
        f"{cipher} {terms} cryptanalysis",
        f"{cipher} {terms} characteristic",
    ]
    all_hits: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    source_results: Dict[str, Any] = {}
    for name, search in SOURCES.items():
        source_hits: List[Dict[str, Any]] = []
        for query in queries:
            try:
                entries = search(query, limit=max(1, min(limit, 10)), since=since)
                entries = [e for e in entries if literature._looks_crypto(e)]
                entries = literature._query_relevance(entries, query)
                for e in entries[:limit]:
                    source_hits.append({
                        "source": name,
                        "query": query,
                        "title": e.get("title"),
                        "year": e.get("year"),
                        "url": e.get("url"),
                        "venue": e.get("venue"),
                    })
            except Exception as exc:
                errors.append({"source": name, "query": query, "error": str(exc)})
        source_results[name] = {
            "hits": len(source_hits),
            "ok": not any(e["source"] == name for e in errors),
        }
        all_hits.extend(source_hits)

    seen = set()
    deduped = []
    for hit in all_hits:
        key = (hit.get("title") or "").strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        deduped.append(hit)
    return {
        "queries": queries,
        "hits": deduped[:max(1, limit)],
        "hit_count": len(deduped),
        "sources": source_results,
        "source_count": len(SOURCES),
        "sources_ok": sum(1 for v in source_results.values() if v["ok"]),
        "errors": errors,
    }


def record_review(conn: sqlite3.Connection, ident: str, risk: str,
                  note: str, reviewer: str = "manual") -> Dict[str, Any]:
    exp = pipeline.get_experiment(conn, str(ident))
    if not exp:
        raise ValueError(f"experiment not found: {ident}")
    if risk not in ("high", "medium", "low", "covered", "unknown"):
        raise ValueError("risk must be high/medium/low/covered/unknown")
    payload = {
        "experiment_id": exp["id"],
        "experiment_slug": exp["slug"],
        "risk": risk,
        "note": note,
        "reviewer": reviewer,
        "can_claim_novel": False if risk != "low" else "manual_review_required",
    }
    eid = evidence.record_evidence(
        conn,
        "manual_novelty_review",
        payload=payload,
        experiment_id=int(exp["id"]),
    )
    payload["evidence_id"] = eid
    return {"ok": True, **payload}


def scan(conn: sqlite3.Connection, ident: str, since: str = "2023-01-01",
         limit: int = 5) -> Dict[str, Any]:
    exp = pipeline.get_experiment(conn, str(ident))
    if not exp:
        raise ValueError(f"experiment not found: {ident}")
    cipher = str(exp.get("cipher_slug") or "")
    method = str(exp.get("method") or "")
    best = exp.get("best_result") or {}
    local = _local_benchmark(conn, cipher, method)
    online = _online_hits(cipher, method, since, max(1, min(limit, 20)))
    hits = online["hits"]
    if online["sources_ok"] == 0:
        risk = "unknown"
    elif len(hits) >= 3:
        risk = "high"
    elif hits:
        risk = "medium"
    elif online["sources_ok"] < 3:
        risk = "unknown"
    else:
        risk = "low"
    result = {
        "ok": True,
        "experiment_id": exp["id"],
        "experiment_slug": exp["slug"],
        "cipher": cipher,
        "method": method,
        "best_result": {
            "rounds": best.get("rounds"),
            "probability_log2": best.get("probability_log2"),
            "log2_lower_bound": best.get("log2_lower_bound"),
            "gap_log2": best.get("gap_log2"),
        },
        "local_benchmark": local,
        "online": online,
        "novelty_risk": risk,
        "novelty_gate": {
            "can_claim_novel": False,
            "reason": "自动检索只能降低重复风险，不能证明新颖性。",
            "needs_manual_review": True,
            "minimum_sources_ok": 3,
            "sources_ok": online["sources_ok"],
        },
        "review_checklist": [
            "逐条打开命中的近五年论文，核对 cipher、method、rounds、probability/weight。",
            "确认攻击模型一致：characteristic vs hull vs key recovery，不能混用。",
            "检查论文的输入/输出差分、活跃 S 盒、数据/时间/存储复杂度。",
            "检查 ePrint/arXiv 预印本与正式版本是否重复。",
            "如果结果与文献相同或更弱，只能写复现/基线。",
            "如果结果更强，仍需独立复现和同行审阅后才可写“新结果”。",
        ],
        "claim_boundary": (
            "low risk 只表示当前检索未命中；不能写成“首次/新颖”。"
            "必须读全文、核对参数与攻击模型后才能下结论。"
        ),
        "since": since,
    }
    evidence.record_evidence(
        conn,
        "novelty_scan",
        payload=result,
        experiment_id=int(exp["id"]),
    )
    return result
