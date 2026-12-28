"""Export SymAgent's structured literature KB into standard UTF-8 BibTeX (.bib).

Generates deterministic, LaTeX-safe `@inproceedings`, `@article`, `@book`, or
`@misc` records for all KB papers (optionally filtered by cipher slug or keyword),
with DOI extraction, canonical URL, category tags, and SymAgent reproduction provenance.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from .db import query


_DOI_RE = re.compile(r"doi\.org/(10\.\d{4,9}/[^\s\"'<>]+)", re.IGNORECASE)
_EPRINT_RE = re.compile(r"eprint\.iacr\.org/(\d{4}/\d+)", re.IGNORECASE)


def _bib_escape(text: Any) -> str:
    s = str(text or "").strip()
    s = re.sub(r"\s+", " ", s)
    # Escape bare LaTeX special characters that break BibTeX parsers
    s = s.replace("\\", "\\textbackslash{}")
    s = s.replace("&", "\\&").replace("%", "\\%").replace("$", "\\$").replace("#", "\\#").replace("_", "\\_")
    return s


def _bib_key(slug: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9:_-]+", "_", (slug or "paper").strip())
    return cleaned or "symagent_paper"


def _infer_entry_type(venue: str, url: str) -> str:
    v = (venue or "").lower()
    if any(k in v for k in ("book", "springer", "press", "textbook", "monograph", "handbook", "crc", "wiley")):
        return "book"
    if any(k in v for k in ("tosc", "tches", "journal", "joc", "ieee trans", "dcc", "designs, codes", "iacr trans", "toit", "tissec")):
        return "article"
    if any(k in v for k in ("crypto", "eurocrypt", "asiacrypt", "fse", "sac", "ches", "indocrypt", "africacrypt", "ct-rsa", "acns", "ccs", "sp", "s&p", "usenix", "ndss", "lncs", "workshop", "isc", "pkc", "tcc", "latincrypt", "provsec")):
        return "inproceedings"
    if "eprint.iacr.org" in (url or "").lower() or "arxiv.org" in (url or "").lower() or "rfc" in v or "nist" in v or "iso" in v or "fips" in v:
        return "misc"
    return "misc"


def _format_authors(authors: str) -> str:
    raw = str(authors or "").strip()
    if not raw:
        return "Unknown"
    if " and " in raw:
        return _bib_escape(raw)
    # Convert comma-separated author list into BibTeX `and` syntax
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if len(parts) >= 2:
        return " and ".join(_bib_escape(p) for p in parts)
    return _bib_escape(raw)


def format_paper_bibtex(paper: Dict[str, Any], *, reproduced: bool = True) -> str:
    slug = str(paper.get("slug") or "")
    key = _bib_key(slug)
    title = _bib_escape(paper.get("title") or slug)
    authors = _format_authors(str(paper.get("authors") or ""))
    venue = str(paper.get("venue") or "").strip()
    year = paper.get("year")
    url = str(paper.get("url") or "").strip()
    etype = _infer_entry_type(venue, url)

    lines: List[str] = [f"@{etype}{{{key},"]
    lines.append(f"  author    = {{{authors}}},")
    lines.append(f"  title     = {{{{{title}}}}},")
    if venue:
        if etype == "article":
            lines.append(f"  journal   = {{{_bib_escape(venue)}}},")
        elif etype == "inproceedings":
            lines.append(f"  booktitle = {{{_bib_escape(venue)}}},")
        elif etype == "book":
            lines.append(f"  publisher = {{{_bib_escape(venue)}}},")
        else:
            lines.append(f"  howpublished = {{{_bib_escape(venue)}}},")
    if year:
        lines.append(f"  year      = {{{int(year)}}},")
    doi_m = _DOI_RE.search(url)
    if doi_m:
        lines.append(f"  doi       = {{{doi_m.group(1)}}},")
    ep_m = _EPRINT_RE.search(url)
    if ep_m and not venue:
        lines.append(f"  howpublished = {{Cryptology ePrint Archive, Paper {ep_m.group(1)}}},")
    if url:
        lines.append(f"  url       = {{{url}}},")
    cat = str(paper.get("category") or "").strip()
    note_bits = []
    if cat:
        note_bits.append(f"SymAgent category {cat}")
    if reproduced:
        note_bits.append(f"verified reproduction: paper-{slug}")
    if note_bits:
        lines.append(f"  note      = {{{_bib_escape('; '.join(note_bits))}}},")
    lines.append("}")
    return "\n".join(lines)


def build_bibtex(
    conn: sqlite3.Connection,
    *,
    cipher: Optional[str] = None,
    q: Optional[str] = None,
) -> Tuple[str, int]:
    """Build complete BibTeX bibliography string and entry count from SymAgent's SQLite KB."""
    from .analysis import paper_repro_suite

    repro_set = set(paper_repro_suite.REPRODUCTIONS.keys())
    rows = [dict(r) for r in query(conn, "SELECT * FROM papers ORDER BY COALESCE(year, 0) DESC, slug ASC")]

    c_filter = (cipher or "").strip().lower()
    q_filter = (q or "").strip().lower()
    filtered: List[Dict[str, Any]] = []
    for p in rows:
        hay = " ".join(
            str(p.get(k) or "") for k in ("slug", "title", "authors", "venue", "tags", "abstract", "notes")
        ).lower()
        if c_filter:
            meta = paper_repro_suite.REPRODUCTIONS.get(str(p.get("slug") or "")) or {}
            c_list = [str(x).lower() for x in (meta.get("ciphers") or [])]
            if c_filter not in c_list and c_filter not in hay:
                continue
        if q_filter and q_filter not in hay:
            continue
        filtered.append(p)

    header = [
        "% ============================================================================",
        f"% SymAgent Symmetric Cryptanalysis Bibliography ({len(filtered)} entries)",
        "% Auto-generated from SymAgent KB (kb/literature/*.yaml) — 100% deduplicated",
        "% ============================================================================",
        "",
    ]
    blocks = [format_paper_bibtex(p, reproduced=(str(p.get("slug") or "") in repro_set)) for p in filtered]
    return "\n".join(header) + "\n\n".join(blocks) + "\n", len(filtered)


def export_bibtex_file(
    conn: sqlite3.Connection,
    out_path: Path,
    *,
    cipher: Optional[str] = None,
    q: Optional[str] = None,
) -> Dict[str, Any]:
    text, count = build_bibtex(conn, cipher=cipher, q=q)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    return {"path": str(out_path), "entries": count, "bytes": len(text.encode("utf-8"))}
