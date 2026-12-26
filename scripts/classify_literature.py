"""Classify unlabelled papers into teacher categories A-K (data-driven, auditable).

Sources of evidence, in order:
1. the attack_type of linked ``attacks`` rows (``attacks.source_slug = papers.slug``);
2. explicit title/abstract keywords for papers without linked attacks
   (hash collisions/preimages, integral distinguishers, quantum/design notes...).

The script writes a separate, reviewable layer ``kb/literature/classification.yaml``
instead of rewriting the original literature files.  ``symagent.kb`` merges this
layer during ingest; each override records its ``basis`` and ``confidence``.

Usage:
    python scripts/classify_literature.py --dry-run
    python scripts/classify_literature.py --apply --ingest
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from symagent.config import KB_DIR  # noqa: E402
from symagent.db import init_db, query  # noqa: E402

OUT_PATH = KB_DIR / "literature" / "classification.yaml"

HASH_RE = (
    "sha-1", "sha1", "sha-2", "sha2", "sha-3", "sha3", "sha256", "sha-256", "sha-512", "sha512",
    "md5", "sm3", "keccak", "xoodyak", "skein", "grostl", "grøstl", "whirlpool", "hash",
)
STREAM_RE = ("stream cipher", "keystream", "chacha", "salsa", "trivium", "grain", "zuc", "ascon", "sponge")

# Non-standard method subcategory labels already present in the KB that map
# unambiguously onto the teacher A-K taxonomy.
SYNONYM_MAP: Dict[str, str] = {
    "differential": "A",
    "related-key-differential": "A",
    "improbable-differential": "A",
    "truncated-differential": "A",
    "neural": "A",
    "differential-linear": "C",
    "integral": "E",
    "statistical-saturation": "E",
    "cube": "F",
    "conditional-cube": "F",
    "linear": "B",
    "preimage": "J",
}
# Subcategories that are worth trying to classify by content when not in SYNONYM_MAP.
TRY_CONTENT_SUBCATS = {"unclassified", "SAT", "SAT/SMT"}

# Ordered mapping from attack_type to teacher subcategory.
TYPE_MAP: Dict[str, str] = {
    "preimage": "J",
    "second-preimage": "J",
    "herding": "J",
    "rebound": "I",
    "super-sbox": "I",
    "collision": "H",
    "chosen-prefix": "H",
    "chosen-prefix-collision": "H",
    "message-modification": "H",
    "differential-linear": "C",
    "boomerang": "D",
    "rectangle": "D",
    "amplified-boomerang": "D",
    "impossible-boomerang": "D",
    "differential": "A",
    "truncated-differential": "A",
    "impossible-differential": "A",
    "rotational-differential": "A",
    "related-key-differential": "A",
    "neural-differential": "A",
    "differential-statistical": "A",
    "differential-collision": "H",
    "linear": "B",
    "zero-correlation-linear": "B",
    "linear-methodology": "B",
    "linear-hull": "B",
    "spectral": "B",
    "integral": "E",
    "zero-sum": "E",
    "neural-integral": "E",
    "division-property": "E",
    "cube": "F",
    "conditional-cube": "F",
    "algebraic": "F",
    "correlation": "F",
    "meet-in-the-middle": "G",
    "biclique": "G",
    "key-recovery": "G",
    "invariant-subspace": "G",
    "slide": "G",
    "related-key": "G",
    "weak-key": "G",
    "probabilistic-neutral-bits": "G",
}
TYPE_PRIORITY = [
    "preimage", "second-preimage", "herding", "rebound", "super-sbox",
    "collision", "chosen-prefix", "chosen-prefix-collision", "message-modification",
    "differential-linear", "boomerang", "rectangle", "amplified-boomerang", "impossible-boomerang",
    "differential", "truncated-differential", "impossible-differential", "rotational-differential",
    "related-key-differential", "neural-differential", "differential-statistical", "differential-collision",
    "linear", "zero-correlation-linear", "linear-methodology", "linear-hull", "spectral",
    "integral", "zero-sum", "neural-integral", "division-property",
    "cube", "conditional-cube", "algebraic", "correlation",
    "meet-in-the-middle", "biclique", "key-recovery", "invariant-subspace", "slide",
    "related-key", "weak-key", "probabilistic-neutral-bits",
]


def _is_hash(text: str) -> bool:
    return any(k in text for k in HASH_RE)


def _is_stream(text: str) -> bool:
    return any(k in text for k in STREAM_RE)


def classify(title: str, abstract: str, attack_types: List[str]) -> Optional[Tuple[str, str, str]]:
    """Return (subcategory, basis, confidence) or None if unknown."""
    text = f"{title} {abstract}".lower()
    types = [str(t).lower() for t in attack_types if t]
    h = _is_hash(text)
    if types:
        chosen = next((t for t in TYPE_PRIORITY if t in types), None)
        if chosen:
            if chosen in ("rebound", "super-sbox"):
                return "I", f"attack_type={chosen}", "high"
            if chosen in ("preimage", "second-preimage", "herding"):
                return "J", f"attack_type={chosen}", "high"
            if h and chosen not in ("collision", "chosen-prefix", "chosen-prefix-collision",
                                    "message-modification", "differential-collision"):
                # boomerang/differential/linear/cube/... applied to a hash target
                return "H", f"attack_type={chosen} on hash target", "high"
            if chosen == "probabilistic-neutral-bits" and _is_stream(text):
                return "F", f"attack_type={chosen} on stream target", "medium"
            return TYPE_MAP[chosen], f"attack_type={chosen}", "high"
    # No usable linked attack: conservative keyword heuristics.
    if h:
        if "preimage" in text:
            return "J", "keyword=hash+preimage", "medium"
        if "rebound" in text or "super-sbox" in text:
            return "I", "keyword=hash+rebound", "medium"
        if "collision" in text or "message modification" in text or "chosen-prefix" in text:
            return "H", "keyword=hash+collision", "medium"
    if "quantum" in text and ("implementation" in text or "circuits" in text or "resources" in text
                              or "quantum analysis" in text or "quantum resource" in text
                              or "reversible quantum" in text):
        return "K", "keyword=quantum implementation/resource evaluation", "medium"
    if "quantum" in text and _is_hash(text):
        return "H", "keyword=quantum+hash", "medium"
    if "quantum" in text and _is_stream(text):
        return "F", "keyword=quantum+stream", "medium"
    # Stream-cipher specific attack methods belong to F even when the abstract
    # also mentions a "variant" or "design" (do not let the design rule swallow
    # attack papers such as "Fast Correlation Cube Attacks").
    if _is_stream(text) and any(k in text for k in (
        "cube", "fast correlation", "correlation attack", "algebraic attack", "pnb",
        "probabilistic neutral", "neutral bit", "guess-and-determine", "state recovery",
        "superpoly", "monomial prediction",
    )):
        return "F", "keyword=stream+stream-specific attack", "high"
    title_l = title.lower()
    if _is_stream(text) and any(k in title_l for k in (
        "keystream generator", "variant", "propose", "design", "architecture", "new stream cipher",
    )):
        return "K", "keyword=stream design/variant", "medium"
    if "weak-key" in text or "weak key" in text:
        return "G", "keyword=weak-key", "medium"
    if "integral" in text:
        return "E", "keyword=integral", "medium"
    if "neural" in text or "deep learning" in text:
        return "A", "keyword=neural distinguisher/attack", "medium"
    if "differential-linear" in text or "boomerang perspective" in text:
        return "C", "keyword=differential-linear", "medium"
    if "meet-in-the-middle" in text or "mitm" in text:
        return "G", "keyword=mitm", "medium"
    if "key recovery" in text or "key-recovery" in text:
        return "G", "keyword=key recovery", "medium"
    if "cube" in text or "correlation" in text or "algebraic" in text:
        return "F", "keyword=stream/algebraic", "medium"
    if "boomerang" in text or "rectangle" in text:
        return "D", "keyword=boomerang/rectangle", "medium"
    if "differential" in text:
        return "A", "keyword=differential", "medium"
    if "linear" in text:
        return "B", "keyword=linear", "medium"
    return None


def _write_overrides(items: List[Dict[str, Any]]) -> None:
    items = sorted(items, key=lambda x: str(x["slug"]))
    body = yaml.safe_dump({"overrides": items}, allow_unicode=True, sort_keys=False, width=120)
    header = (
        "# 文献 A–K 启发式分类层（scripts/classify_literature.py 生成）\n"
        "# 依据：已关联攻击记录的 attack_type（高置信）或标题/摘要关键词（中置信）；\n"
        "# 可在本文件手工修正，或运行 `symagent ingest` 生效。\n"
    )
    OUT_PATH.write_text(header + body, encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate kb/literature/classification.yaml for unlabelled papers")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ingest", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    conn = init_db()
    rows = [dict(r) for r in query(
        conn,
        "SELECT slug,title,abstract,subcategory FROM papers ORDER BY year DESC, slug",
    )]
    rows = [
        r for r in rows
        if not r.get("subcategory")
        or str(r["subcategory"]) in SYNONYM_MAP
        or str(r["subcategory"]) in TRY_CONTENT_SUBCATS
    ]
    existing: Dict[str, Dict[str, Any]] = {}
    if OUT_PATH.exists():
        doc = yaml.safe_load(OUT_PATH.read_text(encoding="utf-8")) or {}
        for item in doc.get("overrides") or []:
            if isinstance(item, dict) and item.get("slug"):
                existing[str(item["slug"])] = dict(item)

    classified, unknown = [], []
    for row in rows:
        slug = str(row["slug"])
        current = str(row.get("subcategory") or "")
        if current in SYNONYM_MAP:
            sub = SYNONYM_MAP[current]
            item = {"slug": slug, "subcategory": sub, "category": "1.1",
                    "basis": f"subcategory-synonym={current}", "confidence": "high"}
            existing[slug] = item
            classified.append({**item, "title": row.get("title")})
            continue
        types = [r["attack_type"] for r in query(
            conn, "SELECT DISTINCT attack_type FROM attacks WHERE source_slug=? AND attack_type IS NOT NULL", (slug,)
        )]
        result = classify(str(row.get("title") or ""), str(row.get("abstract") or ""), types)
        if result and current in TRY_CONTENT_SUBCATS:
            sub, basis, conf = result
            # Only accept content-based reclassification for extra subcats when
            # the result is a clean method match.
            item = {"slug": slug, "subcategory": sub, "category": "1.1", "basis": basis, "confidence": conf}
            existing[slug] = item
            classified.append({**item, "title": row.get("title")})
        elif result:
            sub, basis, conf = result
            item = {"slug": slug, "subcategory": sub, "category": "1.1", "basis": basis, "confidence": conf}
            existing[slug] = item
            classified.append({**item, "title": row.get("title")})
        else:
            unknown.append({"slug": slug, "title": row.get("title")})

    summary = {
        "ok": True, "unclassified_total": len(rows), "classified": len(classified),
        "unknown": len(unknown), "out": str(OUT_PATH), "dry_run": bool(args.dry_run or not args.apply),
        "by_subcategory": {},
        "classified_items": classified, "unknown_items": unknown,
    }
    for item in classified:
        summary["by_subcategory"][item["subcategory"]] = summary["by_subcategory"].get(item["subcategory"], 0) + 1
    if args.apply and not args.dry_run:
        _write_overrides(list(existing.values()))
        if args.ingest:
            from symagent import kb

            summary["ingest"] = kb.ingest_all(conn)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"unclassified={len(rows)} classified={len(classified)} unknown={len(unknown)} "
              f"dist={summary['by_subcategory']} out={OUT_PATH}")
        for item in unknown:
            print(f"  ? {item['slug']} | {str(item['title'])[:80]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
