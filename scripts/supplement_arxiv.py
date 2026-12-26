"""Supplement the KB + full-text library with recent symmetric-cryptanalysis papers from arXiv.

Steps:
1. query the official arXiv API with symmetry-focused cryptanalysis queries;
2. keep entries published from ``--since-year`` whose title/abstract contain
   both a symmetric-cryptography signal and an analysis/attack signal, filtering
   out unrelated results (network/control attacks, LLM jailbreaks, surveys...);
3. dedupe against the KB by normalized title similarity and arXiv ID;
4. classify into A-K (or LLM-agent/LLM-benchmark extension labels);
5. write new papers to ``kb/literature/arxiv-recent-2026.yaml`` and, with
   ``--with-pdf``, download their open-access PDFs into the library and create
   pending excerpt cards.

Usage:
    python scripts/supplement_arxiv.py --dry-run --json
    python scripts/supplement_arxiv.py --limit 12 --apply --with-pdf --ingest
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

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

OUT_PATH = KB_DIR / "literature" / "arxiv-recent-2026.yaml"
NS = {"a": "http://www.w3.org/2005/Atom"}
QUERIES = [
    'abs:"differential cryptanalysis"',
    'abs:"linear cryptanalysis"',
    'abs:"integral cryptanalysis" OR abs:"integral distinguisher"',
    'abs:"block cipher" AND abs:cryptanalysis',
    'abs:"symmetric cryptanalysis" OR abs:"symmetric cipher"',
    'abs:"neural distinguisher" OR abs:"differential-neural"',
    'abs:"hash function" AND (abs:collision OR abs:preimage)',
    'abs:"cryptanalysis" AND (abs:agent OR abs:"large language model" OR abs:LLM OR abs:AI)',
    'abs:"quantum cryptanalysis" OR abs:"quantum collision" OR abs:"quantum circuit" AND abs:cipher',
]
# Strong symmetric-cryptography signals. Multi-word phrases are matched as
# substrings; short tokens (aes/present/gift/...) are matched with word
# boundaries so ordinary words like "representation" or "CubeSats" never match.
CRYPTO_PHRASES = (
    "block cipher", "stream cipher", "symmetric cipher", "symmetric-key", "symmetric key",
    "symmetric cryptanalysis", "hash function", "hash functions", "differential cryptanalysis",
    "linear cryptanalysis", "differential-linear", "integral distinguisher", "integral cryptanalysis",
    "impossible differential", "cube attack", "collision attack", "collision resistance",
    "substitution box", "lightweight cipher", "permutation-based", "power permutation",
    "4-uniform", "boolean function", "differential uniformity", "algebraic immunity",
)
CRYPTO_WORDS = (
    "cryptanalysis", "cryptanalytic", "keccak", "sha1", "sha256", "md5", "sm3", "aes", "present",
    "gift", "skinny", "simon", "speck", "trivium", "grain", "ascon", "chacha", "salsa", "zuc",
    "distinguisher", "preimage", "apn", "sbox", "feistel", "spn", "arx", "lfsr", "nlfsr",
    "keystream", "boomerang",
)
CRYPTO_WORD_RE = re.compile(r"\b(" + "|".join(re.escape(w) for w in CRYPTO_WORDS) + r")\b")


def _has_crypto(text: str) -> bool:
    low = (text or "").lower()
    if any(p in low for p in CRYPTO_PHRASES):
        return True
    return bool(CRYPTO_WORD_RE.search(low))
ANALYSIS_TERMS = (
    "cryptanalysis", "cryptanalytic", "attack", "distinguisher", "collision", "preimage",
    "key recovery", "key-recovery", "security analysis", "security evaluation", "neural",
    "differential", "linear", "integral", "boomerang", "cube", "solver", "sat", "milp",
    "quantum circuit", "reversible",
)
# The title itself must indicate an analysis/attack/security result (not just a
# design or application that happens to mention a cipher name).
TITLE_ANALYSIS_TERMS = (
    "cryptanalysis", "cryptanalytic", "attack", "distinguisher", "collision", "preimage",
    "key recovery", "key-recovery", "security analysis", "security evaluation", "bounds",
    "bounding", "resistance", "breaking", "properties", "analysis", "weakness", "distinguishing",
    "revisited",
)
EXCLUDE_TITLE_TERMS = (
    "network", "control system", "cyber-physical", "jailbreak", "prompt injection", "image encryption",
    "6g", "5g", "uav", "iot", "smart cit", "review", "survey", "puf-based", "actuator",
    "ldpc", "error-correcting", "code-based", "lattice", "protocol", "signature", "voting",
    "commitment",
)
LLM_HINTS = ("llm", "large language model", "agent", "agentic", "ai ")
BENCH_HINTS = ("benchmark", "evaluation", "bench", "capability")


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


def _parse_feed(text: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return items
    for entry in root.findall("a:entry", NS):
        raw_id = entry.findtext("a:id", "", NS) or ""
        aid = raw_id.rsplit("/abs/", 1)[-1]
        base_id = re.sub(r"v\d+$", "", aid)
        title = _clean(entry.findtext("a:title", "", NS))
        summary = _clean(entry.findtext("a:summary", "", NS))
        published = entry.findtext("a:published", "", NS)[:10]
        authors = [_clean(a.findtext("a:name", "", NS)) for a in entry.findall("a:author", NS)]
        items.append({
            "arxiv_id": aid, "base_id": base_id, "title": title, "abstract": summary,
            "published": published, "authors": ", ".join(a for a in authors if a),
            "url": f"https://arxiv.org/abs/{base_id}",
            "pdf_url": f"https://arxiv.org/pdf/{base_id}",
        })
    return items


def query_arxiv(session: requests.Session, query: str, max_results: int = 40,
                timeout: float = 30.0) -> List[Dict[str, Any]]:
    try:
        resp = session.get(
            "https://export.arxiv.org/api/query",
            params={"search_query": query, "start": 0, "max_results": max_results,
                    "sortBy": "submittedDate", "sortOrder": "descending"},
            timeout=timeout,
        )
    except requests.RequestException:
        return []
    if resp.status_code != 200:
        return []
    return _parse_feed(resp.text or "")


def _relevant(title: str, abstract: str) -> bool:
    text = f"{title} {abstract}".lower()
    title_l = title.lower()
    if any(bad in title_l for bad in EXCLUDE_TITLE_TERMS):
        return False
    if not _has_crypto(title):
        # require the title itself to be about cryptography (avoids generic agent/ML papers)
        return False
    if not any(t in title_l for t in TITLE_ANALYSIS_TERMS):
        return False
    if not _has_crypto(text):
        return False
    if not any(t in text for t in ANALYSIS_TERMS):
        return False
    # exclude LLM security papers that are not cryptanalysis
    if ("large language model" in text or "llm" in text) and not any(
        k in text for k in ("cryptanalysis", "cipher", "cryptographic", "symmetric")
    ):
        return False
    return True


def _classify(title: str, abstract: str) -> Optional[tuple]:
    text = f"{title} {abstract}".lower()
    if any(k in text for k in LLM_HINTS) and any(k in text for k in ("cryptanaly", "cipher", "symmetric")):
        if any(k in text for k in BENCH_HINTS):
            return "LLM-benchmark", "keyword=LLM benchmark", "medium"
        return "LLM-agent", "keyword=LLM/agent cryptanalysis", "medium"
    try:
        from classify_literature import classify as classify_fn

        res = classify_fn(title, abstract, [])
        if res:
            return res
    except Exception:
        pass
    return None


def _tags(title: str, abstract: str) -> List[str]:
    text = f"{title} {abstract}".lower()
    tags: List[str] = []
    for key, label in (
        ("differential-linear", "differential-linear"), ("differential", "differential"),
        ("linear", "linear"), ("integral", "integral"), ("impossible", "impossible-differential"),
        ("boomerang", "boomerang"), ("rectangle", "rectangle"), ("cube attack", "cube"),
        ("neural", "neural"), ("quantum", "quantum"), ("collision", "collision"),
        ("preimage", "preimage"), ("sat", "SAT"), ("symmetric", "symmetric"),
        ("agent", "agent"), ("llm", "LLM"), ("hash", "hash"), ("ascon", "Ascon"),
        ("chacha", "ChaCha"), ("trivium", "Trivium"), ("grain", "Grain"), ("keccak", "Keccak"),
    ):
        if key in text and label not in tags:
            tags.append(label)
    for key, label in (("aes", "AES"), ("present", "PRESENT"), ("gift", "GIFT"), ("speck", "SPECK"), ("simon", "SIMON")):
        if re.search(rf"\b{key}\b", text) and label not in tags:
            tags.append(label)
    if not tags:
        tags.append("cryptanalysis")
    return tags[:8]


def download_pdf(session: requests.Session, url: str, dest: Path, timeout: float = 40.0,
                 max_bytes: int = 40 * 1024 * 1024) -> Dict[str, Any]:
    try:
        resp = session.get(url, timeout=timeout, stream=True)
    except requests.RequestException as exc:
        return {"ok": False, "reason": f"request failed: {exc}"}
    if resp.status_code != 200:
        resp.close()
        return {"ok": False, "reason": f"HTTP {resp.status_code}"}
    chunks, size = [], 0
    try:
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            size += len(chunk)
            if size > max_bytes:
                return {"ok": False, "reason": "file too large"}
            chunks.append(chunk)
    finally:
        resp.close()
    data = b"".join(chunks)
    if not data.startswith(b"%PDF"):
        return {"ok": False, "reason": "not a PDF"}
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return {"ok": True, "bytes": len(data), "path": str(dest)}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Supplement KB with recent arXiv symmetric-cryptanalysis papers")
    parser.add_argument("--since-year", type=int, default=2024)
    parser.add_argument("--limit", type=int, default=12)
    parser.add_argument("--delay", type=float, default=1.3)
    parser.add_argument("--with-pdf", action="store_true")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ingest", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    existing = [dict(r) for r in query(conn, "SELECT slug,title,url FROM papers")]
    existing_titles = [str(r.get("title") or "") for r in existing]
    existing_ids = set()
    for row in existing:
        m = re.search(r"arxiv\.org/(?:abs|pdf)/([0-9]{4}\.[0-9]{4,5})", str(row.get("url") or ""))
        if m:
            existing_ids.add(m.group(1))
        m2 = re.search(r"10\.48550/arxiv\.([0-9]{4}\.[0-9]{4,5})", str(row.get("url") or ""), re.I)
        if m2:
            existing_ids.add(m2.group(1))

    generated: List[Dict[str, Any]] = []
    if OUT_PATH.exists():
        doc = yaml.safe_load(OUT_PATH.read_text(encoding="utf-8")) or {}
        generated = [dict(p) for p in (doc.get("papers") or []) if isinstance(p, dict)]
    generated_titles = [str(p.get("title") or "") for p in generated]

    session = requests.Session()
    session.headers.update({"User-Agent": "symagent-research/0.1 (mailto:research@example.org)"})
    candidates: Dict[str, Dict[str, Any]] = {}
    for qi, qtext in enumerate(QUERIES):
        for item in query_arxiv(session, qtext):
            base_id = item["base_id"]
            if base_id in existing_ids or base_id in candidates:
                continue
            year = int(item["published"][:4]) if item["published"][:4].isdigit() else 0
            if year < args.since_year:
                continue
            if not _relevant(item["title"], item["abstract"]):
                continue
            if len(item["abstract"]) < 120:
                continue
            if any(title_similarity(item["title"], t) >= 0.85 for t in existing_titles + generated_titles):
                continue
            cls = _classify(item["title"], item["abstract"])
            if not cls:
                continue
            item["_subcategory"], item["_basis"], item["_confidence"] = cls
            candidates[base_id] = item
        if qi < len(QUERIES) - 1 and args.delay > 0:
            time.sleep(args.delay)

    # Newest first, but keep category balance by sorting on date.
    ordered = sorted(candidates.values(), key=lambda x: x["published"], reverse=True)
    added = []
    for item in ordered[: max(1, int(args.limit))]:
        base_id = item["base_id"]
        slug = "arxiv-" + base_id.replace(".", "-")
        if any(p.get("slug") == slug for p in generated):
            continue
        year = int(item["published"][:4])
        entry = {
            "slug": slug,
            "title": item["title"],
            "authors": item["authors"],
            "year": year,
            "venue": f"arXiv {base_id}",
            "category": "1.1" if item["_subcategory"] in list("ABCDEFGHIJK") else "auto",
            "subcategory": item["_subcategory"],
            "abstract": item["abstract"][:4000],
            "url": item["url"],
            "tags": _tags(item["title"], item["abstract"]),
            "status": "indexed",
            "notes": (
                f"arXiv 自动采集（published {item['published']}，{item['_basis']}/{item['_confidence']}）；"
                "数值/分类待人工复核。"
            ),
        }
        if any(title_similarity(entry["title"], t) >= 0.85 for t in existing_titles + generated_titles):
            continue
        generated.append(entry)
        generated_titles.append(entry["title"])
        added.append({**entry, "_arxiv_id": base_id, "_pdf_url": item["pdf_url"]})

    pdf_summary: List[Dict[str, Any]] = []
    if args.with_pdf and not args.dry_run:
        from symagent import library

        # Archive PDFs for all generated entries that lack a library record.
        for entry in generated:
            base_id = entry["slug"][len("arxiv-"):].replace("-", ".", 1) if entry["slug"].startswith("arxiv-") else ""
            # slugs are arxiv-XXXX-YYYYY (only first hyphen replaced); recover ID from url instead
            m = re.search(r"arxiv\.org/abs/([0-9]{4}\.[0-9]{4,5})", str(entry.get("url") or ""))
            if not m:
                continue
            aid = m.group(1)
            if library.get_paper(conn, str(entry["slug"])):
                continue
            dest = ROOT / "data" / "downloads" / "arxiv" / f"{entry['slug']}.pdf"
            dl = {"ok": True, "path": str(dest)} if (dest.is_file() and dest.stat().st_size > 1000) else download_pdf(
                session, f"https://arxiv.org/pdf/{aid}", dest
            )
            if not dl.get("ok"):
                pdf_summary.append({"slug": entry["slug"], "ok": False, "reason": dl.get("reason")})
                continue
            try:
                paper = library.add_file(
                    conn, Path(dl["path"]), paper_slug=entry["slug"], title=entry["title"],
                    authors=entry.get("authors"), year=entry.get("year"), venue="arXiv",
                    source_url=entry.get("url"),
                )
                try:
                    library.auto_excerpt_card(conn, paper["paper_id"])
                except ValueError:
                    pass
                pdf_summary.append({"slug": entry["slug"], "ok": True, "paper_id": paper["paper_id"],
                                    "pages": paper.get("total_pages")})
            except Exception as exc:
                pdf_summary.append({"slug": entry["slug"], "ok": False, "reason": f"{type(exc).__name__}: {exc}"})
            if args.delay > 0:
                time.sleep(0.5)

    public_added = [{k: v for k, v in item.items() if not k.startswith("_")} for item in added]
    summary = {
        "ok": True, "candidates": len(candidates), "added": len(added),
        "out": str(OUT_PATH), "dry_run": bool(args.dry_run or not args.apply),
        "added_items": public_added, "pdf_items": pdf_summary,
    }
    if args.apply and not args.dry_run and added:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        stored = [{k: v for k, v in p.items() if not k.startswith("_")} for p in generated]
        header = (
            "# arXiv 近期对称密码分析文献自动补充（scripts/supplement_arxiv.py 生成）\n"
            "# 元数据与摘要来自 arXiv 官方 API；status=indexed，数值/分类待人工复核。\n"
        )
        body = yaml.safe_dump({"papers": stored}, allow_unicode=True, sort_keys=False, width=110)
        OUT_PATH.write_text(header + body, encoding="utf-8")
        if args.ingest:
            from symagent import kb

            summary["ingest"] = kb.ingest_all(conn)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"candidates={len(candidates)} added={len(added)} out={OUT_PATH}")
        for item in public_added:
            print(f"  + {item['slug']} [{item['subcategory']}] {item['title'][:85]}")
        for item in pdf_summary:
            print(f"  pdf {item['slug']}: ok={item['ok']} pages={item.get('pages')} {item.get('reason') or ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
