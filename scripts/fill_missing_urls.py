"""Fill missing paper URLs by exact-title matching against official ePrint pages.

For each paper without a ``url`` this script:
1. searches ``https://eprint.iacr.org/search?q=<title>`` for candidate IDs;
2. fetches candidate abstract pages and compares the official page title with
   the KB title (normalised similarity >= 0.85, or containment);
3. records confirmed matches in ``kb/literature/url-fixes.yaml`` (an auditable
   override layer; never guesses a URL when the title does not match).

Usage:
    python scripts/fill_missing_urls.py --dry-run --json
    python scripts/fill_missing_urls.py --apply --ingest
"""

from __future__ import annotations

import argparse
import difflib
import html
import json
import re
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from symagent.config import KB_DIR  # noqa: E402
from symagent.db import init_db, query  # noqa: E402

OUT_PATH = KB_DIR / "literature" / "url-fixes.yaml"
TITLE_RE = re.compile(r"<title>(.*?)</title>", re.S | re.I)
ID_RE = re.compile(r'href="/(\d{4}/\d+)/?"')
EPRINT_SLUG_RE = re.compile(r"^eprint-(\d{4})-(\d+)$")


def _clean(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    return " ".join(html.unescape(text).split())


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
    # Containment only counts when the titles are comparable in length, so a
    # short classic title ("Differential-Linear Cryptanalysis") does not match a
    # longer modern title that merely contains those words.
    if len(short) >= 0.75 * len(long) and (short in long or long in short):
        return max(ratio, 0.95)
    return ratio


def page_title(session: requests.Session, url: str, timeout: float = 20.0) -> Tuple[Optional[str], str]:
    try:
        resp = session.get(url, timeout=timeout)
    except requests.RequestException as exc:
        return None, f"request failed: {exc}"
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}"
    match = TITLE_RE.search(resp.text or "")
    return (_clean(match.group(1)) if match else None), "ok"


def search_candidates(session: requests.Session, title: str, timeout: float = 20.0) -> List[str]:
    q = urllib.parse.quote(title)
    try:
        resp = session.get(f"https://eprint.iacr.org/search?q={q}", timeout=timeout)
    except requests.RequestException:
        return []
    if resp.status_code != 200:
        return []
    seen: List[str] = []
    for match in ID_RE.finditer(resp.text or ""):
        ident = match.group(1)
        if ident not in seen:
            seen.append(ident)
    return seen[:4]


def resolve(session: requests.Session, slug: str, title: str, timeout: float = 20.0) -> Dict[str, Any]:
    direct = EPRINT_SLUG_RE.match(slug)
    if direct:
        ident = f"{direct.group(1)}/{direct.group(2)}"
        page, status = page_title(session, f"https://eprint.iacr.org/{ident}", timeout=timeout)
        if page:
            sim = title_similarity(title, page)
            if sim >= 0.85:
                return {"ok": True, "url": f"https://eprint.iacr.org/{ident}", "matched_title": page,
                        "similarity": round(sim, 3), "method": "slug-eprint-id"}
        return {"ok": False, "reason": f"direct eprint id mismatch ({status})", "page_title": page}
    best: Optional[Dict[str, Any]] = None
    for ident in search_candidates(session, title, timeout=timeout):
        page, status = page_title(session, f"https://eprint.iacr.org/{ident}", timeout=timeout)
        if not page:
            continue
        sim = title_similarity(title, page)
        if best is None or sim > best["similarity"]:
            best = {"ident": ident, "page_title": page, "similarity": round(sim, 3)}
        if sim >= 0.95:
            break
    if best and best["similarity"] >= 0.85:
        return {"ok": True, "url": f"https://eprint.iacr.org/{best['ident']}",
                "matched_title": best["page_title"], "similarity": best["similarity"], "method": "eprint-title-search"}
    return {"ok": False, "reason": "no eprint title match >= 0.85", "best": best}


def _load() -> List[Dict[str, Any]]:
    if not OUT_PATH.exists():
        return []
    doc = yaml.safe_load(OUT_PATH.read_text(encoding="utf-8")) or {}
    return [dict(x) for x in (doc.get("overrides") or []) if isinstance(x, dict) and x.get("slug")]


def _write(items: List[Dict[str, Any]]) -> None:
    items = sorted(items, key=lambda x: str(x["slug"]))
    body = yaml.safe_dump({"overrides": items}, allow_unicode=True, sort_keys=False, width=120)
    header = (
        "# 缺失 URL 补全层（scripts/fill_missing_urls.py 或人工核对生成）\n"
        "# 仅记录经过标题匹配（ePrint 官方页面）或人工确认的链接。\n"
    )
    OUT_PATH.write_text(header + body, encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fill missing paper URLs via ePrint title matching")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ingest", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--delay", type=float, default=0.4)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    existing = {str(item["slug"]): item for item in _load()}
    rows = [dict(r) for r in query(
        conn, "SELECT slug,title FROM papers WHERE url IS NULL OR url='' ORDER BY year, slug"
    )]
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; symagent-research/0.1)"})
    resolved, failed = [], []
    for idx, row in enumerate(rows):
        slug = str(row["slug"])
        if existing.get(slug, {}).get("url"):
            continue
        res = resolve(session, slug, str(row.get("title") or ""))
        if res.get("ok"):
            existing[slug] = {
                "slug": slug, "url": res["url"], "source": res["method"],
                "matched_title": res["matched_title"], "title_similarity": res["similarity"],
            }
            resolved.append({"slug": slug, "title": row["title"], **res})
        else:
            failed.append({"slug": slug, "title": row["title"], "reason": res.get("reason"), "best": res.get("best")})
        if idx < len(rows) - 1 and args.delay > 0:
            time.sleep(args.delay)
    summary = {
        "ok": True, "targets": len(rows), "resolved": len(resolved), "unresolved": len(failed),
        "out": str(OUT_PATH), "dry_run": bool(args.dry_run or not args.apply),
        "resolved_items": resolved, "unresolved_items": failed,
    }
    if args.apply and not args.dry_run and resolved:
        _write(list(existing.values()))
        if args.ingest:
            from symagent import kb

            summary["ingest"] = kb.ingest_all(conn)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"targets={len(rows)} resolved={len(resolved)} unresolved={len(failed)} out={OUT_PATH}")
        for item in resolved:
            print(f"  + {item['slug']} -> {item['url']} (sim={item['similarity']})")
        for item in failed:
            print(f"  - {item['slug']}: {item['reason']} best={item.get('best')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
