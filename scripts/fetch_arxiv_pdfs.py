"""Download open-access arXiv PDFs for KB papers into the full-text library.

Only papers already present in ``papers`` with an arXiv URL (abs/pdf or DOI
10.48550/arxiv.*) are candidates.  PDFs are stored under ``data/downloads``
and then archived by ``symagent.library.add_file`` (content-addressed, page
text extracted).  Failures are reported, never silently ignored.

Usage:
    python scripts/fetch_arxiv_pdfs.py --limit 20 --delay 2 --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from symagent import library  # noqa: E402
from symagent.db import init_db, query  # noqa: E402

ARXIV_PATTERNS = [
    re.compile(r"arxiv\.org/(?:abs|pdf)/([0-9]{4}\.[0-9]{4,5}(?:v\d+)?)", re.I),
    re.compile(r"10\.48550/arxiv\.([0-9]{4}\.[0-9]{4,5}(?:v\d+)?)", re.I),
]
MAX_BYTES = 40 * 1024 * 1024


def arxiv_id_from_url(url: Optional[str]) -> Optional[str]:
    text = str(url or "")
    for pattern in ARXIV_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def download_pdf(session: requests.Session, arxiv_id: str, dest: Path, timeout: float = 40.0) -> Dict[str, Any]:
    url = f"https://arxiv.org/pdf/{arxiv_id}"
    try:
        resp = session.get(url, timeout=timeout, stream=True)
    except requests.RequestException as exc:
        return {"ok": False, "url": url, "reason": f"request failed: {exc}"}
    if resp.status_code != 200:
        return {"ok": False, "url": url, "reason": f"HTTP {resp.status_code}"}
    chunks: List[bytes] = []
    size = 0
    try:
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            size += len(chunk)
            if size > MAX_BYTES:
                return {"ok": False, "url": url, "reason": f"file exceeds {MAX_BYTES} bytes"}
            chunks.append(chunk)
    finally:
        resp.close()
    data = b"".join(chunks)
    if not data.startswith(b"%PDF"):
        return {"ok": False, "url": url, "reason": "response is not a PDF (bot challenge or HTML)"}
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return {"ok": True, "url": url, "bytes": len(data), "path": str(dest)}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Download arXiv PDFs and archive them into the SymAgent library")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--delay", type=float, default=2.0)
    parser.add_argument("--timeout", type=float, default=40.0)
    parser.add_argument("--slug", action="append", default=None)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    rows = [dict(r) for r in query(
        conn,
        "SELECT slug,title,authors,year,venue,subcategory,url FROM papers "
        "WHERE url IS NOT NULL ORDER BY year DESC, slug",
    )]
    targets: List[Dict[str, Any]] = []
    for row in rows:
        if args.slug and row["slug"] not in args.slug:
            continue
        aid = arxiv_id_from_url(row.get("url"))
        if not aid:
            continue
        row["arxiv_id"] = aid
        targets.append(row)
    targets = targets[: max(1, int(args.limit))]

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; symagent-research/0.1)"})
    added, skipped, failed = [], [], []
    for idx, row in enumerate(targets):
        slug = str(row["slug"])
        dest = ROOT / "data" / "downloads" / "arxiv" / f"{slug}.pdf"
        if args.dry_run:
            added.append({"slug": slug, "arxiv_id": row["arxiv_id"], "dry_run": True})
            continue
        if dest.is_file() and dest.stat().st_size > 1000:
            dl = {"ok": True, "url": f"https://arxiv.org/pdf/{row['arxiv_id']}", "bytes": dest.stat().st_size, "path": str(dest)}
        else:
            dl = download_pdf(session, row["arxiv_id"], dest, timeout=args.timeout)
        if not dl.get("ok"):
            failed.append({"slug": slug, "arxiv_id": row["arxiv_id"], "reason": dl.get("reason")})
        else:
            try:
                res = library.add_file(
                    conn, Path(dl["path"]), paper_slug=slug, title=row.get("title"),
                    authors=row.get("authors"), year=row.get("year"), venue=row.get("venue") or "arXiv",
                    source_url=row.get("url"),
                )
                item = {"slug": slug, "arxiv_id": row["arxiv_id"], "paper_id": res.get("paper_id"),
                        "pages": res.get("total_pages"), "exists": res.get("exists")}
                (skipped if res.get("exists") else added).append(item)
            except Exception as exc:
                failed.append({"slug": slug, "arxiv_id": row["arxiv_id"], "reason": f"{type(exc).__name__}: {exc}"})
        if idx < len(targets) - 1 and args.delay > 0:
            time.sleep(args.delay)
    summary = {
        "ok": True, "targets": len(targets), "added": len(added), "skipped": len(skipped),
        "failed": len(failed), "added_items": added, "skipped_items": skipped, "failed_items": failed,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"targets={len(targets)} added={len(added)} skipped={len(skipped)} failed={len(failed)}")
        for item in added:
            print(f"  + {item['slug']} pages={item.get('pages')}")
        for item in failed:
            print(f"  - {item['slug']}: {item.get('reason')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
