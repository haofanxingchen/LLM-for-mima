"""Enrich missing/short abstracts and links from the official arXiv API.

For each KB paper whose abstract is missing or shorter than 80 characters (and
which is not already covered by the ePrint abstract layer), this script queries
the arXiv API by exact title, requires a strict title match (>= 0.90), and
writes the retrieved metadata to ``kb/literature/arxiv-enrichment.yaml``.
Existing URLs are never overwritten.  Failed/no-match lookups are reported.

Usage:
    python scripts/fetch_arxiv_metadata.py --limit 60 --delay 1.5 --apply --ingest
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from symagent.config import KB_DIR  # noqa: E402
from symagent.db import init_db, query  # noqa: E402

OUT_PATH = KB_DIR / "literature" / "arxiv-enrichment.yaml"
NS = {"a": "http://www.w3.org/2005/Atom", "arxiv": "http://arxiv.org/schemas/atom"}
ARXIV_PATTERNS = [
    re.compile(r"arxiv\.org/(?:abs|pdf)/([0-9]{4}\.[0-9]{4,5}(?:v\d+)?)", re.I),
    re.compile(r"10\.48550/arxiv\.([0-9]{4}\.[0-9]{4,5}(?:v\d+)?)", re.I),
]


def _clean(text: str) -> str:
    return " ".join((text or "").split())


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def title_similarity(a: str, b: str) -> float:
    na, nb = _norm(a), _norm(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    ratio = difflib.SequenceMatcher(None, na, nb).ratio()
    short, long = (na, nb) if len(na) <= len(nb) else (nb, na)
    if len(short) >= 0.75 * len(long) and (short in long or long in short):
        return max(ratio, 0.95)
    return ratio


def _load() -> List[Dict[str, Any]]:
    if not OUT_PATH.exists():
        return []
    doc = yaml.safe_load(OUT_PATH.read_text(encoding="utf-8")) or {}
    return [dict(x) for x in (doc.get("overrides") or []) if isinstance(x, dict) and x.get("slug")]


def _write(items: List[Dict[str, Any]]) -> None:
    items = sorted(items, key=lambda x: str(x["slug"]))
    body = yaml.safe_dump({"overrides": items}, allow_unicode=True, sort_keys=False, width=110)
    header = (
        "# arXiv 官方 API 元数据补全层（scripts/fetch_arxiv_metadata.py 生成）\n"
        "# 仅当标题严格匹配（>=0.90）时补全缺失/过短的 abstract、authors、year 与缺失的 url。\n"
    )
    OUT_PATH.write_text(header + body, encoding="utf-8")


def _parse_feed(text: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return items
    for entry in root.findall("a:entry", NS):
        raw_id = entry.findtext("a:id", "", NS) or ""
        aid = raw_id.rsplit("/abs/", 1)[-1]
        title = _clean(entry.findtext("a:title", "", NS))
        summary = _clean(entry.findtext("a:summary", "", NS))
        published = entry.findtext("a:published", "", NS)[:10]
        authors = [(_clean(a.findtext("a:name", "", NS))) for a in entry.findall("a:author", NS)]
        items.append({
            "arxiv_id": aid,
            "title": title,
            "abstract": summary,
            "published": published,
            "authors": ", ".join(a for a in authors if a),
            "url": f"https://arxiv.org/abs/{aid}",
        })
    return items


def lookup(session: requests.Session, title: str, timeout: float = 25.0) -> Dict[str, Any]:
    cleaned = re.sub(r"[^\w\s\-:]", " ", title)
    cleaned = " ".join(cleaned.split())
    # Prefer an exact title-phrase query; fall back to a quoted all-fields query.
    queries = [f'ti:"{cleaned}"', f'all:"{cleaned}"']
    best: Optional[Dict[str, Any]] = None
    for query in queries:
        try:
            resp = session.get(
                "http://export.arxiv.org/api/query",
                params={"search_query": query, "start": 0, "max_results": 5},
                timeout=timeout,
            )
        except requests.RequestException as exc:
            return {"ok": False, "reason": f"request failed: {exc}"}
        if resp.status_code != 200:
            continue
        for item in _parse_feed(resp.text or ""):
            sim = title_similarity(title, item["title"])
            if best is None or sim > best["similarity"]:
                best = {**item, "similarity": round(sim, 3)}
            if sim >= 0.97:
                break
        if best and best["similarity"] >= 0.90:
            break
    if best and best["similarity"] >= 0.90 and len(best.get("abstract") or "") >= 80:
        return {"ok": True, **best}
    return {"ok": False, "reason": "no arXiv title match >= 0.90", "best": best}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Enrich missing abstracts via the official arXiv API")
    parser.add_argument("--limit", type=int, default=60)
    parser.add_argument("--delay", type=float, default=1.5)
    parser.add_argument("--timeout", type=float, default=25.0)
    parser.add_argument("--slug", action="append", default=None)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ingest", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    rows = [dict(r) for r in query(
        conn,
        "SELECT slug,title,abstract,url FROM papers ORDER BY year DESC, slug",
    )]
    existing = {str(item["slug"]): item for item in _load()}
    targets = []
    for row in rows:
        slug = str(row["slug"])
        if args.slug and slug not in args.slug:
            continue
        if len(str(row.get("abstract") or "")) >= 80:
            continue
        if len(str(existing.get(slug, {}).get("abstract") or "")) >= 80:
            continue
        targets.append(row)
    targets = targets[: max(1, int(args.limit))]

    session = requests.Session()
    session.headers.update({"User-Agent": "symagent-research/0.1 (mailto:research@example.org)"})
    resolved, failed = [], []
    for idx, row in enumerate(targets):
        slug = str(row["slug"])
        res = lookup(session, str(row.get("title") or ""), timeout=args.timeout)
        if res.get("ok"):
            existing[slug] = {
                "slug": slug,
                "abstract": res["abstract"][:4000],
                "authors": res.get("authors") or None,
                "year": int(res["published"][:4]) if (res.get("published") or "")[:4].isdigit() else None,
                "url": res["url"],
                "arxiv_id": res["arxiv_id"],
                "matched_title": res["title"],
                "source": f"arxiv-api:{res['arxiv_id']}",
                "title_similarity": res["similarity"],
            }
            resolved.append({"slug": slug, "arxiv_id": res["arxiv_id"], "similarity": res["similarity"],
                             "chars": len(res["abstract"])})
        else:
            failed.append({"slug": slug, "reason": res.get("reason"), "best": res.get("best")})
        if idx < len(targets) - 1 and args.delay > 0:
            time.sleep(args.delay)
    summary = {
        "ok": True, "targets": len(targets), "resolved": len(resolved), "failed": len(failed),
        "out": str(OUT_PATH), "dry_run": bool(args.dry_run or not args.apply),
        "resolved_items": resolved, "failed_items": failed,
    }
    if args.apply and not args.dry_run and resolved:
        _write(list(existing.values()))
        if args.ingest:
            from symagent import kb

            summary["ingest"] = kb.ingest_all(conn)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"targets={len(targets)} resolved={len(resolved)} failed={len(failed)} out={OUT_PATH}")
        for item in resolved:
            print(f"  + {item['slug']} -> arXiv:{item['arxiv_id']} (sim={item['similarity']}, {item['chars']} chars)")
        for item in failed[:15]:
            print(f"  - {item['slug']}: {item['reason']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
