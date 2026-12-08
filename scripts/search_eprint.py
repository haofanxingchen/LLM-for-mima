"""Search ePrint and print or append candidate literature entries.

This is a small, dependency-light alternative to a full MCP literature server:
it uses ePrint's public search HTML and writes YAML drafts for manual review.

Examples:
    python scripts/search_eprint.py "PRESENT differential-linear" --limit 5
    python scripts/search_eprint.py "SM4 linear" --append-draft kb/literature/inbox.yaml
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import quote_plus

import requests
import yaml
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
HEADERS = {"User-Agent": "Mozilla/5.0 (SymAgent literature search)"}


def parse_results(query: str, limit: int) -> List[Dict[str, Any]]:
    url = f"https://eprint.iacr.org/search?q={quote_plus(query)}"
    resp = requests.get(url, headers=HEADERS, timeout=40)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    out: List[Dict[str, Any]] = []
    for block in soup.select("div.mb-4")[:limit]:
        paperlink = block.select_one("a.paperlink")
        if not paperlink:
            continue
        eprint_id = paperlink.get("href", "").strip("/")
        if not re.match(r"^\d{4}/\d+$", eprint_id):
            continue
        title_node = block.select_one("div.ms-md-4 strong")
        authors_node = block.select_one("div.ms-md-4 span.fst-italic")
        abstract_node = block.select_one("p.search-abstract")
        date_text = block.get_text(" ", strip=True)
        m = re.search(r"Last updated:\s*(\d{4}-\d{2}-\d{2})", date_text)
        out.append(
            {
                "eprint_id": eprint_id,
                "year": int(eprint_id[:4]),
                "title": title_node.get_text(" ", strip=True) if title_node else "",
                "authors": authors_node.get_text(" ", strip=True) if authors_node else "",
                "abstract": abstract_node.get_text(" ", strip=True) if abstract_node else "",
                "updated": m.group(1) if m else "",
                "url": f"https://eprint.iacr.org/{eprint_id}",
            }
        )
    return out


def to_yaml_entry(p: Dict[str, Any]) -> Dict[str, Any]:
    slug = "eprint-" + p["eprint_id"].replace("/", "-")
    return {
        "slug": slug,
        "title": p["title"],
        "authors": p["authors"],
        "year": p["year"],
        "venue": f"ePrint {p['eprint_id']}",
        "category": "inbox",
        "subcategory": "unclassified",
        "abstract": p["abstract"][:1200],
        "url": p["url"],
        "file_path": None,
        "tags": ["eprint", "inbox"],
        "status": "draft",
        "notes": f"由 scripts/search_eprint.py 检索生成；更新时间 {p.get('updated') or 'unknown'}，需人工分类与核验。",
    }


def _norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", title).strip().lower()


def append_draft(path: Path, entries: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    papers: List[Dict[str, Any]] = []
    seen_slugs: set[str] = set()
    seen_urls: set[str] = set()
    seen_titles: set[str] = set()

    # Deduplicate against every literature YAML (including the inbox itself).
    for lit_path in sorted((ROOT / "kb" / "literature").glob("*.yaml")):
        try:
            doc = yaml.safe_load(lit_path.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        for p in doc.get("papers", []):
            if p.get("slug"):
                seen_slugs.add(p["slug"])
            if p.get("url"):
                seen_urls.add(p["url"])
            if p.get("title"):
                seen_titles.add(_norm_title(p["title"]))

    if path.exists():
        existing = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        papers = existing.get("papers", [])
        seen_slugs.update(p.get("slug") for p in papers if p.get("slug"))
        seen_urls.update(p.get("url") for p in papers if p.get("url"))
        seen_titles.update(_norm_title(p.get("title", "")) for p in papers if p.get("title"))

    for e in entries:
        if e["slug"] in seen_slugs or e["url"] in seen_urls or _norm_title(e["title"]) in seen_titles:
            continue
        papers.append(e)
        seen_slugs.add(e["slug"])
        seen_urls.add(e["url"])
        seen_titles.add(_norm_title(e["title"]))
    path.write_text(yaml.safe_dump({"papers": papers}, allow_unicode=True, sort_keys=False), encoding="utf-8")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Search ePrint for candidate papers")
    parser.add_argument("query")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--append-draft", type=Path, default=None)
    parser.add_argument("--require", action="append", default=[], help="只保留标题/摘要包含该词的论文（可多次）")
    args = parser.parse_args(argv)

    results = parse_results(args.query, args.limit)
    if args.require:
        needles = [x.lower() for x in args.require]
        results = [
            p for p in results
            if any(n in (p["title"] + " " + p["abstract"]).lower() for n in needles)
        ]
    if args.json:
        print(yaml.safe_dump({"papers": results}, allow_unicode=True, sort_keys=False))
    else:
        for p in results:
            print(f"[{p['eprint_id']}] {p['title']}")
            print(f"  {p['authors']}")
            print(f"  {p['url']}")
            if p["abstract"]:
                print(f"  {p['abstract'][:220]}...")
            print()
    if args.append_draft:
        append_draft(args.append_draft, [to_yaml_entry(p) for p in results])
        print(f"appended {len(results)} drafts -> {args.append_draft}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
