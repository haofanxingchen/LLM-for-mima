"""Supplement the KB with recent stream-cipher cryptanalysis papers from ePrint.

The official ePrint search pages expose (for each hit) the paper ID, last
updated date, title, authors and an abstract snippet; each abstract page then
gives the full abstract.  This script:

1. runs a set of stream-cipher-focused queries against ePrint search;
2. keeps hits from ``--since-year`` (default 2023) whose title/abstract contain
   stream-cipher keywords and cryptanalysis keywords;
3. skips papers already in the KB (by ePrint URL/ID or title similarity >=0.9);
4. fetches each abstract page, confirms the title, and appends the paper to
   ``kb/literature/eprint-stream-2026.yaml`` with category/subcategory assigned
   by the same heuristics used in ``classify_literature.py``.

Usage:
    python scripts/supplement_eprint.py --dry-run --json
    python scripts/supplement_eprint.py --limit 20 --apply --ingest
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
SCRIPTS = ROOT / "scripts"
for path in (SRC, SCRIPTS):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from symagent.config import KB_DIR  # noqa: E402
from symagent.db import init_db, query  # noqa: E402

OUT_PATH = KB_DIR / "literature" / "eprint-stream-2026.yaml"
RESULT_RE = re.compile(
    r'<div class="mb-4">\s*<div class="d-flex"><a title="(?P<id>\d{4}/\d+)"[^>]*>.*?'
    r'Last updated:\s*(?P<date>\d{4}-\d{2}-\d{2}).*?'
    r"<strong>(?P<title>.*?)</strong>.*?"
    r'fst-italic">(?P<authors>.*?)</span>.*?'
    r'search-abstract">(?P<abstract>.*?)</p>',
    re.S | re.I,
)
TITLE_RE = re.compile(r"<title>(.*?)</title>", re.S | re.I)
ABSTRACT_RE = re.compile(r"Abstract\s*</h5>\s*<p[^>]*>(.*?)</p>", re.S | re.I)

QUERIES = [
    "stream cipher cryptanalysis",
    "Trivium cryptanalysis",
    "Grain stream cipher",
    "ZUC stream cipher",
    "ChaCha cryptanalysis",
    "Salsa20 cryptanalysis",
    "keystream generator cryptanalysis",
    "fast correlation attack",
    "algebraic attack stream cipher",
    "cube attack stream cipher",
]
STREAM_KEYWORDS = ("stream cipher", "keystream", "trivium", "grain", "zuc", "chacha", "salsa20",
                   "lfsr", "nlfsr", "ascon", "filter generator", "combiner")
ATTACK_KEYWORDS = ("attack", "cryptanalysis", "distinguisher", "key recovery", "key-recovery",
                   "collision", "preimage", "security analysis", "weak key", "weak-key", "analysis")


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
    # Catch "original vs extended version" duplicates while still rejecting
    # short generic titles (e.g. "Differential-Linear Cryptanalysis").
    if len(short) >= 0.65 * len(long) and (short in long or long in short):
        return max(ratio, 0.95)
    return ratio


def search(session: requests.Session, query_text: str, timeout: float = 25.0) -> List[Dict[str, Any]]:
    url = "https://eprint.iacr.org/search?" + urllib.parse.urlencode({"q": query_text})
    try:
        resp = session.get(url, timeout=timeout)
    except requests.RequestException:
        return []
    if resp.status_code != 200:
        return []
    items = []
    for match in RESULT_RE.finditer(resp.text or ""):
        items.append({
            "ident": match.group("id"),
            "date": match.group("date"),
            "title": _clean(match.group("title")),
            "authors": _clean(match.group("authors")),
            "snippet": _clean(match.group("abstract")),
        })
    return items


def fetch_full(session: requests.Session, ident: str, timeout: float = 20.0) -> Dict[str, Any]:
    url = f"https://eprint.iacr.org/{ident}"
    try:
        resp = session.get(url, timeout=timeout)
    except requests.RequestException as exc:
        return {"ok": False, "reason": f"request failed: {exc}"}
    if resp.status_code != 200:
        return {"ok": False, "reason": f"HTTP {resp.status_code}"}
    page = resp.text or ""
    tm = TITLE_RE.search(page)
    am = ABSTRACT_RE.search(page)
    if not am:
        return {"ok": False, "reason": "abstract block not found"}
    return {"ok": True, "url": url, "page_title": _clean(tm.group(1)) if tm else "",
            "abstract": _clean(am.group(1))}


def _classify(title: str, abstract: str) -> Tuple[str, str, str]:
    try:
        from classify_literature import classify as classify_fn

        res = classify_fn(title, abstract, [])
    except Exception:
        res = None
    if res:
        return res
    text = f"{title} {abstract}".lower()
    if any(k in text for k in ("trivium", "grain", "zuc", "chacha", "salsa", "keystream", "stream cipher", "lfsr", "nlfsr")):
        return "F", "keyword=stream cipher", "medium"
    return "K", "keyword=fallback", "low"


def _tags(title: str, abstract: str) -> List[str]:
    text = f"{title} {abstract}".lower()
    tags = ["stream-cipher"]
    for key, label in (
        ("trivium", "Trivium"), ("grain", "Grain"), ("zuc", "ZUC"), ("chacha", "ChaCha"),
        ("salsa", "Salsa20"), ("ascon", "Ascon"), ("cube", "cube"), ("algebraic", "algebraic"),
        ("correlation", "correlation"), ("quantum", "quantum"), ("neural", "neural"),
        ("differential", "differential"), ("linear", "linear"), ("integral", "integral"),
    ):
        if key in text and label not in tags:
            tags.append(label)
    return tags


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Supplement KB with recent stream-cipher papers from ePrint search")
    parser.add_argument("--since-year", type=int, default=2023)
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--delay", type=float, default=0.6)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ingest", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    existing = [dict(r) for r in query(conn, "SELECT slug,title,url FROM papers")]
    existing_idents = set()
    for row in existing:
        url = str(row.get("url") or "")
        m = re.search(r"eprint\.iacr\.org/(\d{4}/\d+)", url)
        if m:
            existing_idents.add(m.group(1))
        m2 = re.match(r"eprint-(\d{4})-(\d+)", str(row.get("slug") or ""))
        if m2:
            existing_idents.add(f"{m2.group(1)}/{m2.group(2)}")
    existing_titles = [str(r.get("title") or "") for r in existing]

    # Load any previously generated entries so reruns are idempotent.
    generated: List[Dict[str, Any]] = []
    if OUT_PATH.exists():
        doc = yaml.safe_load(OUT_PATH.read_text(encoding="utf-8")) or {}
        generated = [dict(p) for p in (doc.get("papers") or []) if isinstance(p, dict)]
    generated_titles = [str(p.get("title") or "") for p in generated]

    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; symagent-research/0.1)"})
    candidates: Dict[str, Dict[str, Any]] = {}
    for qi, qtext in enumerate(QUERIES):
        hits = search(session, qtext)
        for hit in hits:
            ident = hit["ident"]
            year = int(hit["date"][:4]) if hit["date"][:4].isdigit() else 0
            if year < args.since_year:
                continue
            if ident in existing_idents:
                continue
            text = f"{hit['title']} {hit['snippet']}".lower()
            title_l = hit["title"].lower()
            # Require a stream-cipher signal in the title itself (avoids generic
            # hash/block-cipher papers that merely mention "keystream" once).
            if not any(k in title_l for k in STREAM_KEYWORDS):
                continue
            if not any(k in text for k in ATTACK_KEYWORDS):
                continue
            if ident not in candidates:
                candidates[ident] = hit
        if qi < len(QUERIES) - 1 and args.delay > 0:
            time.sleep(args.delay)

    added, skipped, failed = [], [], []
    for ident in sorted(candidates, key=lambda x: candidates[x]["date"], reverse=True):
        if len(added) >= args.limit:
            break
        hit = candidates[ident]
        if any(title_similarity(hit["title"], t) >= 0.9 for t in existing_titles + generated_titles):
            skipped.append({"ident": ident, "title": hit["title"], "reason": "duplicate title in KB/batch"})
            continue
        full = fetch_full(session, ident)
        if args.delay > 0:
            time.sleep(args.delay)
        if not full.get("ok"):
            failed.append({"ident": ident, "title": hit["title"], "reason": full.get("reason")})
            continue
        sim = title_similarity(hit["title"], full.get("page_title") or "")
        if sim < 0.85:
            failed.append({"ident": ident, "title": hit["title"], "reason": f"page title mismatch ({sim:.2f})"})
            continue
        abstract = full["abstract"]
        if len(abstract) < 80:
            failed.append({"ident": ident, "title": hit["title"], "reason": "abstract too short"})
            continue
        year, num = ident.split("/")
        sub, basis, conf = _classify(hit["title"], abstract)
        entry = {
            "slug": f"eprint-{year}-{int(num)}" if not num.startswith("0") else f"eprint-{year}-{num}",
            "title": hit["title"],
            "authors": hit["authors"],
            "year": int(year),
            "venue": f"ePrint {ident}",
            "category": "1.1",
            "subcategory": sub,
            "abstract": abstract[:4000],
            "url": f"https://eprint.iacr.org/{ident}",
            "tags": _tags(hit["title"], abstract),
            "status": "indexed",
            "notes": (
                f"ePrint 搜索自动采集（{hit['date']}，{basis}/{conf}）；"
                "轮数/复杂度等数值待按原文人工核验。"
            ),
        }
        generated.append(entry)
        generated_titles.append(entry["title"])
        added.append({"slug": entry["slug"], "subcategory": sub, "basis": basis,
                      "confidence": conf, "title": entry["title"], "date": hit["date"]})

    summary = {
        "ok": True, "candidates": len(candidates), "added": len(added), "skipped": len(skipped),
        "failed": len(failed), "out": str(OUT_PATH), "dry_run": bool(args.dry_run or not args.apply),
        "added_items": added, "skipped_items": skipped[:20], "failed_items": failed[:20],
    }
    if args.apply and not args.dry_run and added:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        header = (
            "# ePrint 流密码方向近期文献自动补充（scripts/supplement_eprint.py 生成）\n"
            "# 元数据与摘要来自 ePrint 官方搜索/摘要页；status=indexed，数值字段待人工核验。\n"
        )
        body = yaml.safe_dump({"papers": generated}, allow_unicode=True, sort_keys=False, width=110)
        OUT_PATH.write_text(header + body, encoding="utf-8")
        if args.ingest:
            from symagent import kb

            summary["ingest"] = kb.ingest_all(conn)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"candidates={len(candidates)} added={len(added)} skipped={len(skipped)} failed={len(failed)} out={OUT_PATH}")
        for item in added:
            print(f"  + {item['slug']} [{item['subcategory']}] {item['title'][:80]} ({item['basis']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
