"""Gap-driven literature automation.

The existing ``literature.auto_update`` can search sources, but the user still
has to invent the queries and classify the drafts.  This module closes that
loop:

1. derive queries from the live knowledge base (thin ciphers, missing method
   families, weak hash subcategories, stale recent coverage);
2. call the existing multi-source search (OpenAlex/Crossref/arXiv/ePrint/...);
3. classify the new drafts into the A-K / category scheme with a transparent
   keyword heuristic;
4. promote high-confidence drafts into ``kb/literature/auto.yaml`` and ingest.

Nothing here marks a paper as *verified*.  ``status: auto`` means "collected
and heuristically classified"; a human or the agent can still review it.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import kb, literature
from .config import DATA_DIR
from .db import query

# ---------------------------------------------------------------------------
# 1) Gap plan
# ---------------------------------------------------------------------------

METHOD_QUERIES = {
    "integral": ("integral cryptanalysis division property", "integral / division property"),
    "impossible-differential": ("impossible differential cryptanalysis", "impossible differential"),
    "boomerang": ("boomerang rectangle attack", "boomerang / rectangle"),
    "differential-linear": ("differential-linear cryptanalysis", "differential-linear"),
    "key-recovery": ("key recovery attack block cipher", "key recovery"),
    "zero-correlation": ("zero-correlation linear cryptanalysis", "zero-correlation"),
    "neural": ("neural differential cryptanalysis", "neural distinguisher"),
    "cube": ("cube attack stream cipher", "cube attack"),
}


def _default_since() -> str:
    return f"{dt.date.today().year - 2}-01-01"


def _aliases(name: str, slug: str) -> List[str]:
    parts = [name] + re.split(r"[()/]", name or "")
    out: List[str] = []
    for part in parts:
        part = (part or "").strip()
        if len(part) < 3 or part.isdigit():
            continue
        if part not in out:
            out.append(part)
    slug_words = (slug or "").replace("-", " ").strip()
    if len(slug_words) >= 3 and slug_words not in out:
        out.append(slug_words)
    return out


def _cipher_gap_rows(conn: sqlite3.Connection, since_year: int) -> List[Dict[str, Any]]:
    ciphers = [dict(r) for r in query(conn, "SELECT slug,name,family FROM ciphers")]
    papers = [dict(r) for r in query(conn, "SELECT slug,title,abstract,year FROM papers")]
    rows: List[Dict[str, Any]] = []
    for cipher in ciphers:
        aliases = _aliases(str(cipher.get("name") or ""), str(cipher.get("slug") or ""))
        patterns = [
            re.compile(r"(?<![A-Za-z0-9])" + re.escape(alias) + r"(?![A-Za-z0-9])", re.I)
            for alias in aliases
        ]
        total = 0
        recent = 0
        latest = None
        for paper in papers:
            text = f"{paper.get('title') or ''} {paper.get('abstract') or ''}"
            if not patterns or not any(pattern.search(text) for pattern in patterns):
                continue
            total += 1
            year = paper.get("year")
            if year is not None:
                year = int(year)
                latest = year if latest is None else max(latest, year)
                if year >= since_year:
                    recent += 1
        rows.append({
            "slug": cipher.get("slug"),
            "name": cipher.get("name"),
            "family": cipher.get("family"),
            "total": total,
            "recent": recent,
            "latest": latest,
        })
    rows.sort(key=lambda row: (row["recent"], -(row["latest"] or 0), row["slug"]))
    return rows


def _keyword_recent(conn: sqlite3.Connection, since_year: int, keyword: str) -> int:
    variants = {
        keyword.lower(),
        keyword.lower().replace("-", " "),
        keyword.lower().replace(" ", "-"),
    }
    clauses = " OR ".join(
        "lower(title || ' ' || COALESCE(abstract, '')) LIKE ?" for _ in variants
    )
    params = [since_year] + [f"%{variant}%" for variant in variants]
    row = conn.execute(
        f"SELECT COUNT(*) FROM papers WHERE year >= ? AND ({clauses})",
        params,
    ).fetchone()
    return int(row[0] if row else 0)


def gap_plan(conn: sqlite3.Connection, max_queries: int = 8,
             since: Optional[str] = None) -> Dict[str, Any]:
    """Derive a ranked query plan from the live KB."""
    since = since or _default_since()
    since_year = int(str(since)[:4]) if str(since)[:4].isdigit() else dt.date.today().year - 2
    candidates: List[Dict[str, Any]] = []

    def add(query: str, reason: str, priority: int) -> None:
        query = " ".join(query.split())
        if not query:
            return
        candidates.append({"query": query, "reason": reason, "priority": priority})

    for row in _cipher_gap_rows(conn, since_year):
        recent = int(row.get("recent") or 0)
        latest = row.get("latest")
        name = str(row.get("name") or row.get("slug"))
        if recent == 0:
            add(
                f'"{name}" cryptanalysis',
                f"{name}: {since_year}+ 文献 0 篇（latest={latest or '-'}）",
                100 if latest is None else 60,
            )
        elif recent == 1:
            add(
                f'"{name}" differential linear integral cryptanalysis',
                f"{name}: {since_year}+ 仅 {recent} 篇",
                40,
            )

    for key, (query, label) in METHOD_QUERIES.items():
        count = _keyword_recent(conn, since_year, key.replace("-", " "))
        if count < 2:
            add(
                f"{query} {since_year}",
                f"方法族 {label}: {since_year}+ 仅 {count} 篇",
                80,
            )

    for sub, query, label in (
        ("I", "fixed point super-sbox cryptanalysis", "I 固定点/Super-Sbox"),
        ("J", "preimage attack hash function", "J 原像/第二原像"),
    ):
        row = conn.execute(
            "SELECT COUNT(*) FROM papers WHERE year >= ? AND subcategory = ?",
            (since_year, sub),
        ).fetchone()
        count = int(row[0] if row else 0)
        if count < 1:
            add(f"{query} {since_year}", f"{label}: {since_year}+ 仅 {count} 篇", 70)

    ai_count = _keyword_recent(conn, since_year, "LLM cryptanalysis")
    if ai_count < 2:
        add(
            f"LLM automated cryptanalysis {since_year}",
            f"AI/自动研究: {since_year}+ 仅 {ai_count} 篇",
            50,
        )

    # Deduplicate by normalized query, keeping the highest priority/reason.
    best: Dict[str, Dict[str, Any]] = {}
    for item in candidates:
        key = item["query"].lower()
        if key not in best or item["priority"] > best[key]["priority"]:
            best[key] = item
    ranked = sorted(best.values(), key=lambda x: (-x["priority"], x["query"]))
    ranked = ranked[: max(1, int(max_queries))]
    return {
        "since": since,
        "max_queries": max_queries,
        "queries": ranked,
        "candidate_count": len(candidates),
        "unique_count": len(best),
    }


# ---------------------------------------------------------------------------
# 2) Heuristic classification
# ---------------------------------------------------------------------------

# Order matters: the first matching rule wins for the subcategory.
CLASSIFY_RULES: Sequence[tuple[str, str, tuple[str, ...]]] = (
    ("1.2", "J", ("preimage", "second-preimage", "second preimage", "pseudo-preimage")),
    ("1.2", "H", ("collision", "near-collision", "chosen-prefix", "chosen prefix",
                  "hash function", "md5", "sha-1", "sha1", "sha-256", "sha256",
                  "sha-3", "sha3", "sm3", "keccak", "blake", "groestl")),
    ("1.2", "I", ("fixed point", "super-sbox", "super sbox", "sidetrack")),
    ("1.1", "C", ("differential-linear", "differential linear", "dl distinguisher")),
    ("1.1", "D", ("boomerang", "rectangle attack", "related-key", "related key",
                  "yoyo", "impossible boomerang")),
    ("1.1", "E", ("integral", "square attack", "cube attack", "division property",
                  "monomial prediction", "saturation", "zero-sum")),
    ("1.1", "G", ("meet-in-the-middle", "meet in the middle", "biclique", "subspace",
                  "dissection", "mitm")),
    ("1.1", "F", ("algebraic", "gröbner", "groebner", "sat solver", "smt", "milp",
                  "cp-sat", "cpsat", "automatic search", "solver", "constraint")),
    ("1.1", "A", ("impossible differential", "truncated differential", "high-order",
                  "higher-order", "rotational", "differential cryptanalysis",
                  "differential trail", "differential characteristic")),
    ("1.1", "B", ("zero-correlation", "zero correlation", "linear hull",
                  "linear cryptanalysis", "linear approximation", "linear trail",
                  "linear characteristic")),
    ("1.1", "K", ("feistel", "arx", "sponge", "s-box", "sbox", "mds",
                  "tweakable", "design", "structure")),
)

AI_TERMS = ("llm", "large language model", "language model", "agent", "automated cryptanalysis",
            "neural", "machine learning", "deep learning")


def _confidence(score: int) -> float:
    return round(min(0.95, 0.45 + 0.10 * score), 2)


def _band(confidence: float) -> str:
    if confidence >= 0.75:
        return "high"
    if confidence >= 0.60:
        return "medium"
    return "low"


def classify_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Return category/subcategory/confidence with title-weighted keywords."""
    title = str(entry.get("title") or "").lower()
    body = " ".join(
        str(entry.get(key) or "")
        for key in ("abstract", "venue", "tags")
    ).lower()
    text = title + " " + body
    matched: List[str] = []
    if any(term in text for term in AI_TERMS):
        matched.append("ai")
        # Solver/automation papers stay in F; application papers go to K.
        sub = "F" if any(term in text for term in ("solver", "sat", "milp", "constraint")) else "K"
        confidence = _confidence(3)
        return {"category": "4", "subcategory": sub,
                "confidence": confidence, "confidence_band": _band(confidence),
                "needs_review": confidence < 0.75, "matched": matched}
    for category, subcategory, needles in CLASSIFY_RULES:
        hits: List[str] = []
        score = 0
        for needle in needles:
            if needle in title:
                hits.append(needle)
                score += 2
            elif needle in body:
                hits.append(needle)
                score += 1
        if hits:
            matched.extend(hits)
            confidence = _confidence(score)
            return {"category": category, "subcategory": subcategory,
                    "confidence": confidence, "confidence_band": _band(confidence),
                    "needs_review": confidence < 0.75, "matched": matched}
    if literature._looks_crypto(entry):
        return {"category": "1.1", "subcategory": "K", "confidence": 0.35,
                "confidence_band": "low", "needs_review": True, "matched": []}
    return {"category": "inbox", "subcategory": "unclassified",
            "confidence": 0.0, "confidence_band": "low", "needs_review": True,
            "matched": []}


# ---------------------------------------------------------------------------
# 3) Promote drafts into auto.yaml
# ---------------------------------------------------------------------------

def _authoritative_index(auto_path: Path) -> tuple[set, set, set]:
    slugs: set[str] = set()
    urls: set[str] = set()
    titles: set[str] = set()
    for path in sorted(literature.LIT_DIR.glob("*.yaml")):
        if path in (literature.INBOX_PATH, literature.GITHUB_PATH, auto_path):
            continue
        try:
            papers = literature._load_papers(path)
        except Exception:
            continue
        for paper in papers:
            if paper.get("slug"):
                slugs.add(str(paper["slug"]))
            if paper.get("url"):
                urls.add(literature._norm_url(str(paper["url"])))
            if paper.get("title"):
                titles.add(literature._norm_title(str(paper["title"])))
    return slugs, urls, titles


def promote_drafts(dry_run: bool = False, min_confidence: float = 0.55,
                   since_year: Optional[int] = None,
                   max_items: int = 50,
                   only_slugs: Optional[set] = None) -> Dict[str, Any]:
    """Move high-confidence drafts from inbox/github to ``auto.yaml``."""
    auto_path = literature.LIT_DIR / "auto.yaml"
    auto_papers = literature._load_papers(auto_path) if auto_path.exists() else []
    slugs, urls, titles = _authoritative_index(auto_path)
    for paper in auto_papers:
        if paper.get("slug"):
            slugs.add(str(paper["slug"]))
        if paper.get("url"):
            urls.add(literature._norm_url(str(paper["url"])))
        if paper.get("title"):
            titles.add(literature._norm_title(str(paper["title"])))

    report: Dict[str, Any] = {
        "dry_run": dry_run,
        "min_confidence": min_confidence,
        "promoted": 0,
        "kept": 0,
        "by_category": {},
        "items": [],
        "files": {},
    }
    by_category: Counter = Counter()
    for path in (literature.INBOX_PATH, literature.GITHUB_PATH):
        papers = literature._load_papers(path)
        kept: List[Dict[str, Any]] = []
        promoted_here = 0
        for paper in papers:
            if len(report["items"]) >= max_items:
                kept.append(paper)
                continue
            if not literature._looks_crypto(paper):
                kept.append(paper)
                continue
            year = paper.get("year")
            if since_year is not None and year is not None and int(year) < since_year:
                kept.append(paper)
                continue
            slug = str(paper.get("slug") or "")
            if only_slugs is not None and slug not in only_slugs:
                kept.append(paper)
                continue
            url = literature._norm_url(str(paper.get("url") or ""))
            title = literature._norm_title(str(paper.get("title") or ""))
            if (slug and slug in slugs) or (url and url in urls) or (title and title in titles):
                continue  # exact duplicate: drop safely
            classified = classify_entry(paper)
            if classified["confidence"] < min_confidence:
                kept.append(paper)
                continue
            entry = dict(paper)
            entry["category"] = classified["category"]
            entry["subcategory"] = classified["subcategory"]
            entry["status"] = "auto"
            tags = [tag for tag in (entry.get("tags") or []) if tag not in ("inbox", "github")]
            for tag in ("auto", "auto-classified"):
                if tag not in tags:
                    tags.append(tag)
            entry["tags"] = tags
            note = f"SymAgent auto-updated {dt.date.today().isoformat()}；分类为启发式，需人工复核。"
            entry["notes"] = (str(entry.get("notes") or "").strip() + " " + note).strip()
            auto_papers.append(entry)
            if slug:
                slugs.add(slug)
            if url:
                urls.add(url)
            if title:
                titles.add(title)
            by_category[f"{classified['category']}-{classified['subcategory']}"] += 1
            report["items"].append({
                "slug": slug,
                "title": entry.get("title"),
                "category": classified["category"],
                "subcategory": classified["subcategory"],
                "confidence": round(classified["confidence"], 2),
                "confidence_band": classified.get("confidence_band"),
                "needs_review": classified.get("needs_review"),
                "matched": classified["matched"],
            })
            report["promoted"] += 1
            promoted_here += 1
        report["kept"] += len(kept)
        report["files"][path.name] = {"kept": len(kept), "promoted": promoted_here}
        if promoted_here and not dry_run:
            literature._write_papers(path, kept)

    report["by_category"] = dict(by_category)
    if report["promoted"] and not dry_run:
        literature._write_papers(auto_path, auto_papers)
    return report


# ---------------------------------------------------------------------------
# 4) One complete cycle + Markdown
# ---------------------------------------------------------------------------

def auto_cycle(conn: sqlite3.Connection,
               queries: Optional[List[str]] = None,
               sources: str = "crossref,arxiv,openalex,eprint",
               limit: int = 8,
               since: Optional[str] = None,
               max_queries: int = 8,
               promote: bool = True,
               promote_existing: bool = False,
               ingest: bool = True,
               dry_run: bool = False,
               out: Optional[str] = None) -> Dict[str, Any]:
    since = since or _default_since()
    plan = gap_plan(conn, max_queries=max_queries, since=since)
    if queries:
        plan = {
            "since": since,
            "max_queries": max_queries,
            "queries": [{"query": q, "reason": "user-provided", "priority": 100} for q in queries],
            "candidate_count": len(queries),
            "unique_count": len(queries),
        }
    query_texts = [item["query"] for item in plan["queries"]]

    def _draft_slugs() -> set:
        out: set = set()
        for path in (literature.INBOX_PATH, literature.GITHUB_PATH):
            for paper in literature._load_papers(path):
                if paper.get("slug"):
                    out.add(str(paper["slug"]))
        return out

    before = _draft_slugs() if (promote and not promote_existing) else None
    update = literature.auto_update(
        queries=query_texts,
        limit=limit,
        sources=sources,
        dry_run=dry_run,
        since=since,
    )
    if before is not None:
        only_slugs = _draft_slugs() - before
    else:
        only_slugs = None
    promotion = (
        promote_drafts(dry_run=dry_run, since_year=int(str(since)[:4]),
                       only_slugs=only_slugs)
        if promote else {"promoted": 0, "kept": 0, "items": [], "by_category": {}}
    )
    ingest_stats: Dict[str, int] = {}
    if ingest and not dry_run:
        ingest_stats = kb.ingest_all(conn)
    report = {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "since": since,
        "sources": sources,
        "dry_run": dry_run,
        "promote_existing": promote_existing,
        "plan": plan,
        "update": update,
        "promotion": promotion,
        "ingest": ingest_stats,
    }
    if not dry_run:
        history_dir = DATA_DIR / "literature_auto"
        history_dir.mkdir(parents=True, exist_ok=True)
        (history_dir / "last.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        (history_dir / f"{stamp}.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(to_markdown(report), encoding="utf-8")
    return report


def plan_markdown(plan: Dict[str, Any]) -> str:
    lines = [
        "# 文献缺口查询计划",
        "",
        f"> 窗口：{plan.get('since', '-')}；候选 {plan.get('candidate_count', 0)} 条，"
        f"去重后 {plan.get('unique_count', 0)} 条，输出 {len(plan.get('queries') or [])} 条。",
        "",
        "| 优先级 | 查询 | 原因 |",
        "| ---: | --- | --- |",
    ]
    for item in plan.get("queries") or []:
        lines.append(f"| {item.get('priority', '-')} | `{item.get('query')}` | {item.get('reason')} |")
    lines.append("")
    return "\n".join(lines)


def to_markdown(report: Dict[str, Any]) -> str:
    update = report.get("update") or {}
    promo = report.get("promotion") or {}
    plan = report.get("plan") or {}
    added = update.get("added") or {}
    lines = [
        "# 文献自动更新报告",
        "",
        f"> 生成时间：{report.get('generated_at', '-')}；窗口：{report.get('since', '-')}；"
        f"源：`{report.get('sources', '-')}`；dry_run={report.get('dry_run')}。",
        "",
        "## 1. 缺口查询计划",
        "",
        "| 优先级 | 查询 | 原因 |",
        "| ---: | --- | --- |",
    ]
    for item in plan.get("queries") or []:
        lines.append(f"| {item.get('priority', '-')} | `{item.get('query')}` | {item.get('reason')} |")
    lines.extend([
        "",
        "## 2. 抓取结果",
        "",
        f"- 各源新增：{', '.join(f'{k}={v}' for k, v in added.items()) or '-'}",
        f"- 错误：{len(update.get('errors') or [])} 条",
        "",
        "## 3. 自动分类与入库",
        "",
        f"- 提升到 `kb/literature/auto.yaml`：**{promo.get('promoted', 0)}** 条",
        f"- 保留在 inbox/github：{promo.get('kept', 0)} 条",
        f"- 分类分布：{promo.get('by_category') or '-'}",
        f"- ingest：{report.get('ingest') or '-'}",
        "",
    ])
    items = promo.get("items") or []
    if items:
        lines.extend([
            "| slug | 标题 | 分类 | 置信度 | 命中词 |",
            "| --- | --- | --- | ---: | --- |",
        ])
        for item in items:
            lines.append(
                f"| {item.get('slug')} | {str(item.get('title') or '')[:80]} | "
                f"{item.get('category')}-{item.get('subcategory')} | "
                f"{item.get('confidence')} | {', '.join(item.get('matched') or []) or '-'} |"
            )
        lines.append("")
    lines.extend([
        "## 4. 边界",
        "",
        "- `status: auto` 只表示自动采集 + 启发式分类，**不是 verified**。",
        "- 自动分类基于标题/摘要关键词；最终分类和攻击字段仍需人工或 agent 复核。",
        "- 网络源失败会写入 `update.errors`，不会阻塞其他源。",
        "",
    ])
    return "\n".join(lines)
