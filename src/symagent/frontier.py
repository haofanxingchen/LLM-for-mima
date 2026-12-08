"""Freshness scan for research directions.

This is a literature radar, not a novelty proof.  It queries public metadata
APIs for recent work in several symmetric-cryptanalysis directions and writes a
Markdown summary that can be reviewed before starting a new experiment.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import literature

DEFAULT_DIRECTIONS = [
    ("differential", "differential cryptanalysis"),
    ("linear", "linear cryptanalysis"),
    ("impossible-differential", "impossible differential cryptanalysis"),
    ("integral", "integral cryptanalysis"),
    ("boomerang", "boomerang cryptanalysis"),
    ("differential-linear", "differential-linear cryptanalysis"),
    ("automated-sat-milp", "SAT MILP automated cryptanalysis"),
    ("arx", "ARX differential cryptanalysis"),
    ("hash", "hash collision preimage cryptanalysis"),
    ("llm", "LLM cryptanalysis"),
]

SOURCES = [
    ("openalex", literature.search_openalex),
    ("crossref", literature.search_crossref),
    ("arxiv", literature.search_arxiv),
    ("eprint", literature.search_eprint),
]


def scan(
    directions: Optional[List[tuple[str, str]]] = None,
    since: str = "2025-01-01",
    limit: int = 5,
) -> Dict[str, Any]:
    directions = directions or DEFAULT_DIRECTIONS
    report: Dict[str, Any] = {"since": since, "limit": limit, "directions": [], "errors": []}
    for slug, query in directions:
        seen: set[str] = set()
        entries: List[Dict[str, Any]] = []
        for source, func in SOURCES:
            try:
                if source == "eprint":
                    items = func(query, limit=limit, since=since)
                else:
                    items = func(query, limit=limit, since=since)
            except Exception as exc:  # network / rate limit / anti-bot
                report["errors"].append({"direction": slug, "source": source, "error": str(exc)})
                continue
            items = [e for e in items if literature._looks_crypto(e)]
            items = literature._query_relevance(items, query)
            for item in items:
                key = literature._norm_title(item.get("title", ""))
                if not key or key in seen:
                    continue
                seen.add(key)
                item = dict(item)
                item["_source"] = source
                entries.append(item)
        entries.sort(key=lambda x: (x.get("year") or 0), reverse=True)
        report["directions"].append(
            {
                "slug": slug,
                "query": query,
                "count": len(entries),
                "entries": entries[:limit],
            }
        )
    return report


def to_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# 研究方向最新文献雷达")
    lines.append("")
    lines.append(f"- since: `{report.get('since')}`")
    lines.append(f"- 每个方向显示最近 `{report.get('limit')}` 条（去重后）")
    lines.append("- 数据源：OpenAlex / Crossref / arXiv / ePrint")
    lines.append("")
    lines.append("> 这是“避免重复”的检查清单，不是新颖性证明。正式开题/写论文前仍需读全文、核对定理与实验设置。")
    lines.append("")
    for direction in report.get("directions", []):
        lines.append(f"## {direction['slug']}")
        lines.append("")
        lines.append(f"查询：`{direction['query']}`；去重后 {direction['count']} 条。")
        lines.append("")
        if not direction["entries"]:
            lines.append("- 本次没有拉到结果；换关键词或手动检查。")
            lines.append("")
            continue
        lines.append("| 年份 | 标题 | 来源 | 链接 |")
        lines.append("| ---: | --- | --- | --- |")
        for e in direction["entries"]:
            title = (e.get("title") or "").replace("|", "\\|")
            venue = (e.get("venue") or "").replace("|", "\\|")
            lines.append(
                f"| {e.get('year') or '-'} | {title} | {e.get('_source', '')} / {venue} | {e.get('url') or ''} |"
            )
        lines.append("")
    if report.get("errors"):
        lines.append("## 抓取错误")
        lines.append("")
        for err in report["errors"]:
            lines.append(f"- `{err['direction']}` / `{err['source']}`: {err['error']}")
        lines.append("")
    return "\n".join(lines) + "\n"
