"""Fetch missing abstracts for ePrint papers from the official abstract pages.

The ePrint PDF endpoint may be protected by a bot challenge, but the abstract
page (``https://eprint.iacr.org/<year>/<num>``) is normally readable.  This
script only reads public metadata (title + abstract), verifies that the page
title is reasonably similar to the KB title, and writes the result to
``kb/literature/eprint-abstracts.yaml`` (an enrichment layer; never modifies
verified status).  Run ``symagent ingest`` afterwards (or pass ``--ingest``).

Usage:
    python scripts/fetch_eprint_abstracts.py --limit 40 --delay 0.8 --ingest
"""

from __future__ import annotations

import argparse
import datetime as dt
import difflib
import html
import json
import re
import sys
import time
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

OUT_PATH = KB_DIR / "literature" / "eprint-abstracts.yaml"
SLUG_RE = re.compile(r"^eprint-(\d{4})-(\d+)$")
TITLE_RE = re.compile(r"<title>(.*?)</title>", re.S | re.I)
ABSTRACT_RE = re.compile(r"Abstract\s*</h5>\s*<p[^>]*>(.*?)</p>", re.S | re.I)
TAG_RE = re.compile(r"<[^>]+>")


def _clean(text: str) -> str:
    text = TAG_RE.sub(" ", text or "")
    text = html.unescape(text)
    return " ".join(text.split())


def _norm_title(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _title_similar(a: str, b: str) -> float:
    na, nb = _norm_title(a), _norm_title(b)
    if not na or not nb:
        return 0.0
    if na == nb or na in nb or nb in na:
        return 1.0
    return difflib.SequenceMatcher(None, na, nb).ratio()


def _load_overrides() -> List[Dict[str, Any]]:
    if not OUT_PATH.exists():
        return []
    doc = yaml.safe_load(OUT_PATH.read_text(encoding="utf-8")) or {}
    items = doc.get("overrides") or []
    return [dict(x) for x in items if isinstance(x, dict) and x.get("slug")]


def _write_overrides(items: List[Dict[str, Any]]) -> None:
    items = sorted(items, key=lambda x: str(x.get("slug")))
    body = yaml.safe_dump({"overrides": items}, allow_unicode=True, sort_keys=False, width=100)
    header = (
        "# ePrint 官方摘要页自动补全层（scripts/fetch_eprint_abstracts.py 生成）\n"
        "# 仅保存公开标题/摘要，供 symagent ingest 时补全缺失字段；不改变任何 verified 标记。\n"
    )
    OUT_PATH.write_text(header + body, encoding="utf-8")


def fetch_one(session: requests.Session, slug: str, kb_title: str,
              timeout: float = 20.0) -> Dict[str, Any]:
    match = SLUG_RE.match(slug)
    if not match:
        return {"slug": slug, "ok": False, "reason": "not an eprint-YYYY-NNNN slug"}
    url = f"https://eprint.iacr.org/{match.group(1)}/{match.group(2)}"
    try:
        resp = session.get(url, timeout=timeout)
    except requests.RequestException as exc:
        return {"slug": slug, "ok": False, "url": url, "reason": f"request failed: {exc}"}
    if resp.status_code != 200:
        return {"slug": slug, "ok": False, "url": url, "reason": f"HTTP {resp.status_code}"}
    page = resp.text or ""
    title_match = TITLE_RE.search(page)
    page_title = _clean(title_match.group(1)) if title_match else ""
    abstract_match = ABSTRACT_RE.search(page)
    if not abstract_match:
        return {"slug": slug, "ok": False, "url": url, "reason": "abstract block not found", "page_title": page_title}
    abstract = _clean(abstract_match.group(1))
    if len(abstract) < 60:
        return {"slug": slug, "ok": False, "url": url, "reason": "abstract too short", "page_title": page_title}
    sim = _title_similar(page_title, kb_title)
    if sim < 0.55:
        return {"slug": slug, "ok": False, "url": url, "reason": f"title mismatch (similarity={sim:.2f})",
                "page_title": page_title, "kb_title": kb_title}
    return {
        "slug": slug, "ok": True, "url": url, "abstract": abstract[:4000],
        "page_title": page_title, "similarity": round(sim, 3),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch missing ePrint abstracts into kb/literature/eprint-abstracts.yaml")
    parser.add_argument("--limit", type=int, default=40)
    parser.add_argument("--delay", type=float, default=0.8)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--slug", action="append", default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--ingest", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    rows = [dict(r) for r in query(
        conn,
        "SELECT slug,title,abstract,url FROM papers WHERE slug LIKE 'eprint-%' ORDER BY year DESC, slug",
    )]
    existing = {str(item["slug"]): item for item in _load_overrides()}
    targets: List[Dict[str, Any]] = []
    for row in rows:
        slug = str(row["slug"])
        if args.slug and slug not in args.slug:
            continue
        if len(str(row.get("abstract") or "")) >= 80:
            continue
        old = existing.get(slug, {})
        if len(str(old.get("abstract") or "")) >= 80:
            continue
        targets.append(row)
    targets = targets[: max(1, int(args.limit))]

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; symagent-research/0.1)"})
    fetched, failed = [], []
    for idx, row in enumerate(targets):
        slug = str(row["slug"])
        res = fetch_one(session, slug, str(row.get("title") or ""), timeout=args.timeout)
        if res.get("ok"):
            existing[slug] = {
                "slug": slug,
                "abstract": res["abstract"],
                "source": res["url"],
                "fetched_at": dt.date.today().isoformat(),
            }
            fetched.append({"slug": slug, "chars": len(res["abstract"]), "similarity": res["similarity"]})
        else:
            failed.append(res)
        if idx < len(targets) - 1 and args.delay > 0:
            time.sleep(args.delay)
    if fetched and not args.dry_run:
        _write_overrides(list(existing.values()))
    summary = {
        "ok": True,
        "targets": len(targets),
        "fetched": len(fetched),
        "failed": len(failed),
        "out": str(OUT_PATH),
        "dry_run": bool(args.dry_run),
        "fetched_items": fetched,
        "failed_items": failed,
    }
    if args.ingest and fetched and not args.dry_run:
        from symagent import kb

        summary["ingest"] = kb.ingest_all(conn)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"targets={len(targets)} fetched={len(fetched)} failed={len(failed)} out={OUT_PATH}")
        for item in fetched:
            print(f"  + {item['slug']} ({item['chars']} chars, sim={item['similarity']})")
        for item in failed:
            print(f"  - {item.get('slug')}: {item.get('reason')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
