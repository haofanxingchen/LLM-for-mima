"""Literature inbox: user-added papers and lightweight source updates.

The knowledge base is YAML-first.  This module provides:

* ``add_paper``: append a user-curated paper to ``kb/literature/user.yaml``;
* ``search_eprint``: public ePrint search (HTML, no API key);
* ``search_github``: GitHub repository search as a fallback when paper sites
  are blocked by human-verification pages;
* ``auto_update``: append deduplicated drafts to dedicated inbox files.

Nothing here marks a paper as verified.  Draft entries are meant to be reviewed
and moved/edited by the user or an agent.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote_plus

import requests
import yaml
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .config import KB_DIR

LIT_DIR = KB_DIR / "literature"
USER_PATH = LIT_DIR / "user.yaml"
INBOX_PATH = LIT_DIR / "inbox.yaml"
GITHUB_PATH = LIT_DIR / "github.yaml"
ENRICHMENT_PATH = LIT_DIR / "enrichment.yaml"

DEFAULT_QUERIES = [
    "symmetric cryptanalysis",
    "differential cryptanalysis",
    "linear cryptanalysis",
    "automatic cryptanalysis",
    "LLM cryptanalysis",
]
HEADERS = {"User-Agent": "Mozilla/5.0 (SymAgent literature updater)"}


def _http_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        status=3,
        backoff_factor=1.0,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


SESSION = _http_session()


def _slugify(text: str, limit: int = 60) -> str:
    text = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "-", text.lower()).strip("-")
    return text[:limit] or "paper"


def _norm_title(title: str) -> str:
    text = (title or "").lower()
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"[^0-9a-z\u4e00-\u9fff]+", " ", text)
    return " ".join(text.split())


def _norm_url(url: str) -> str:
    text = (url or "").strip().lower().rstrip("/")
    if text.startswith("http://"):
        text = "https://" + text[len("http://"):]
    return text


def _load_papers(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return list(data.get("papers", []))


def _write_papers(path: Path, papers: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump({"papers": papers}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )


def _existing_index() -> Tuple[set, set, set]:
    slugs: set[str] = set()
    urls: set[str] = set()
    titles: set[str] = set()
    for path in sorted(LIT_DIR.glob("*.yaml")):
        try:
            papers = _load_papers(path)
        except Exception:
            continue
        for p in papers:
            if p.get("slug"):
                slugs.add(str(p["slug"]))
            if p.get("url"):
                urls.add(_norm_url(str(p["url"])))
            if p.get("title"):
                titles.add(_norm_title(str(p["title"])))
    return slugs, urls, titles


def _load_enrichment() -> List[Dict[str, Any]]:
    if not ENRICHMENT_PATH.exists():
        return []
    data = yaml.safe_load(ENRICHMENT_PATH.read_text(encoding="utf-8")) or {}
    raw = data.get("overrides") or []
    if not isinstance(raw, list):
        return []
    return [dict(item) for item in raw if isinstance(item, dict) and item.get("slug")]


def _write_enrichment(items: List[Dict[str, Any]]) -> None:
    ENRICHMENT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ENRICHMENT_PATH.write_text(
        yaml.safe_dump({"overrides": items}, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )


def enrich_from_crossref(conn=None, limit: int = 20, dry_run: bool = True) -> Dict[str, Any]:
    """Fill missing paper URLs/abstracts from an exact Crossref title match.

    The result is stored in ``kb/literature/enrichment.yaml`` as an override
    layer; the original literature YAML files are never rewritten.
    """
    from .db import init_db, query

    owned = conn is None
    conn = conn or init_db()
    rows = query(
        conn,
        "SELECT slug,title,url,abstract,authors,venue,year FROM papers "
        "WHERE (url IS NULL OR url='' OR abstract IS NULL OR abstract='') "
        "AND status <> 'draft' ORDER BY CASE status WHEN 'seed' THEN 0 ELSE 1 END, slug LIMIT ?",
        (max(1, int(limit)),),
    )
    existing = {str(item["slug"]): dict(item) for item in _load_enrichment()}
    updates: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    skipped: List[str] = []
    for row in rows:
        title = str(row["title"] or "")
        try:
            entries = search_crossref(title, limit=5)
        except Exception as exc:
            errors.append({"slug": row["slug"], "error": str(exc)})
            continue
        wanted = _norm_title(title)
        match = next((e for e in entries if _norm_title(str(e.get("title") or "")) == wanted), None)
        if not match:
            skipped.append(str(row["slug"]))
            continue
        item = existing.setdefault(str(row["slug"]), {"slug": str(row["slug"])})
        changed = {}
        for field in ("url", "abstract", "authors", "venue"):
            if not row[field] and match.get(field):
                item[field] = match[field]
                changed[field] = match[field]
        if changed:
            updates.append({"slug": row["slug"], "fields": sorted(changed), "title": title})
        elif len(item) == 1:
            existing.pop(str(row["slug"]), None)
    if updates and not dry_run:
        _write_enrichment(sorted(existing.values(), key=lambda x: str(x["slug"])))
    if owned:
        conn.close()
    return {
        "ok": not errors,
        "dry_run": dry_run,
        "checked": len(rows),
        "matched": len(rows) - len(skipped) - len(errors),
        "updated": len(updates),
        "skipped": skipped,
        "errors": errors,
        "updates": updates,
        "path": str(ENRICHMENT_PATH),
    }


def _openalex_abstract_for_row(row: Dict[str, Any]) -> str:
    """Return an OpenAlex abstract for one DB row, or an empty string."""
    url = str(row.get("url") or "")
    if "doi.org/" in url:
        doi = url.split("doi.org/", 1)[1].strip()
        try:
            resp = SESSION.get(
                f"https://api.openalex.org/works/https://doi.org/{doi}",
                params={"mailto": os.environ.get("OPENALEX_MAILTO", "symagent@example.org")},
                headers=HEADERS,
                timeout=40,
            )
            if resp.status_code == 200:
                abstract = _openalex_abstract(resp.json().get("abstract_inverted_index"))
                if len(abstract) >= 80:
                    return abstract
        except Exception:
            pass
    title = str(row.get("title") or "")
    wanted = _norm_title(title)
    try:
        entries = search_openalex(title, limit=5)
    except Exception:
        return ""
    for entry in entries:
        if _norm_title(str(entry.get("title") or "")) != wanted:
            continue
        abstract = str(entry.get("abstract") or "")
        if len(abstract) >= 80:
            return abstract
    return ""


def enrich_from_openalex(conn=None, limit: int = 50, dry_run: bool = True) -> Dict[str, Any]:
    """Fill missing paper abstracts from OpenAlex (DOI first, then exact title).

    Like the Crossref pass, this writes only ``enrichment.yaml``; the primary
    literature YAML files stay untouched.  OpenAlex abstracts are metadata,
    not a claim that the paper's numbers have been reproduced.
    """
    from .db import init_db, query

    owned = conn is None
    conn = conn or init_db()
    rows = query(
        conn,
        "SELECT slug,title,url,abstract,authors,venue,year FROM papers "
        "WHERE (abstract IS NULL OR abstract='') AND status <> 'draft' "
        "ORDER BY CASE status WHEN 'seed' THEN 0 ELSE 1 END, slug LIMIT ?",
        (max(1, int(limit)),),
    )
    existing = {str(item["slug"]): dict(item) for item in _load_enrichment()}
    updates: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    skipped: List[str] = []
    for row in rows:
        try:
            abstract = _openalex_abstract_for_row(dict(row))
        except Exception as exc:
            errors.append({"slug": str(row["slug"]), "error": str(exc)})
            continue
        if not abstract:
            skipped.append(str(row["slug"]))
            continue
        item = existing.setdefault(str(row["slug"]), {"slug": str(row["slug"])})
        item["abstract"] = abstract[:1500]
        updates.append({"slug": row["slug"], "fields": ["abstract"], "title": row["title"]})
    if updates and not dry_run:
        _write_enrichment(sorted(existing.values(), key=lambda x: str(x["slug"])))
    if owned:
        conn.close()
    return {
        "ok": not errors,
        "dry_run": dry_run,
        "checked": len(rows),
        "matched": len(rows) - len(skipped) - len(errors),
        "updated": len(updates),
        "skipped": skipped,
        "errors": errors,
        "updates": updates,
        "path": str(ENRICHMENT_PATH),
    }


def add_paper(
    title: str,
    authors: str = "",
    year: Optional[int] = None,
    venue: str = "",
    url: str = "",
    category: str = "user",
    subcategory: str = "manual",
    abstract: str = "",
    tags: Optional[Iterable[str]] = None,
    notes: str = "",
    slug: Optional[str] = None,
    status: str = "user",
) -> Dict[str, Any]:
    """Append one paper to ``kb/literature/user.yaml`` and return the entry."""
    title = (title or "").strip()
    if not title:
        raise ValueError("title is required")
    if year is None:
        year = dt.date.today().year
    year = int(year)

    papers = _load_papers(USER_PATH)
    slugs, urls, titles = _existing_index()

    base_slug = slug or f"user-{year}-{_slugify(title)}"
    candidate = base_slug
    n = 2
    while candidate in slugs:
        candidate = f"{base_slug}-{n}"
        n += 1

    if url and _norm_url(url) in urls:
        raise ValueError(f"paper with this URL already exists: {url}")
    if _norm_title(title) in titles:
        raise ValueError(f"paper with this title already exists: {title}")

    entry = {
        "slug": candidate,
        "title": title,
        "authors": authors.strip(),
        "year": year,
        "venue": venue.strip(),
        "category": category.strip() or "user",
        "subcategory": subcategory.strip() or "manual",
        "abstract": abstract.strip(),
        "url": url.strip(),
        "file_path": None,
        "tags": [t.strip() for t in (tags or []) if str(t).strip()],
        "status": status.strip() or "user",
        "notes": notes.strip(),
    }
    papers.append(entry)
    _write_papers(USER_PATH, papers)
    return entry


def _parse_eprint_results(query: str, limit: int) -> List[Dict[str, Any]]:
    url = f"https://eprint.iacr.org/search?q={quote_plus(query)}"
    resp = SESSION.get(url, headers=HEADERS, timeout=40)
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


def _eprint_entry(p: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "slug": "eprint-" + p["eprint_id"].replace("/", "-"),
        "title": p.get("title", ""),
        "authors": p.get("authors", ""),
        "year": p.get("year"),
        "venue": f"ePrint {p['eprint_id']}",
        "category": "inbox",
        "subcategory": "unclassified",
        "abstract": (p.get("abstract") or "")[:1200],
        "url": p.get("url", ""),
        "file_path": None,
        "tags": ["eprint", "inbox"],
        "status": "draft",
        "notes": (
            "由 SymAgent 自动更新生成；"
            f"更新时间 {p.get('updated') or 'unknown'}，需人工分类与核验。"
        ),
    }


def _since_year(since: Optional[str]) -> Optional[int]:
    if not since:
        return None
    m = re.match(r"^(\d{4})", str(since))
    return int(m.group(1)) if m else None


def _filter_since(entries: List[Dict[str, Any]], since: Optional[str]) -> List[Dict[str, Any]]:
    year = _since_year(since)
    if year is None:
        return entries
    return [e for e in entries if (e.get("year") or 0) >= year]


def _filter_until(entries: List[Dict[str, Any]], until: Optional[str]) -> List[Dict[str, Any]]:
    year = _since_year(until)
    if year is None:
        return entries
    return [e for e in entries if e.get("year") is not None and int(e["year"]) <= year]


def search_eprint(query: str, limit: int = 10, require: Optional[List[str]] = None,
                  since: Optional[str] = None) -> List[Dict[str, Any]]:
    entries = _filter_since([_eprint_entry(p) for p in _parse_eprint_results(query, limit)], since)
    if require:
        needles = [n for n in require if n]
        kept = []
        for e in entries:
            text = e.get("title", "") + " " + e.get("abstract", "")
            lower = text.lower()
            if any(
                (n in text) if n.isupper() else (n.lower() in lower)
                for n in needles
            ):
                kept.append(e)
        entries = kept
    return entries


def _strip_tags(text: str) -> str:
    return BeautifulSoup(text or "", "html.parser").get_text(" ", strip=True)


def _filter_require(entries: List[Dict[str, Any]], require: Optional[List[str]]) -> List[Dict[str, Any]]:
    if not require:
        return entries
    needles = [n for n in require if n]
    kept = []
    for e in entries:
        text = (e.get("title") or "") + " " + (e.get("abstract") or "")
        lower = text.lower()
        if any((n in text) if n.isupper() else (n.lower() in lower) for n in needles):
            kept.append(e)
    return kept


CRYPTO_TERMS = [
    "crypt", "cipher", "encrypt", "decrypt", "hash", "symmetric",
    "block cipher", "stream cipher", "aead", "s-box", "sbox",
    "key recovery", "differential cryptanalysis", "linear cryptanalysis",
    "impossible differential", "zero-correlation", "boomerang", "integral attack",
    "PRESENT", "AES", "SM4", "Ascon", "GIFT", "SKINNY", "SPECK", "SIMON",
]


def _looks_crypto(entry: Dict[str, Any]) -> bool:
    text = (entry.get("title") or "") + " " + (entry.get("abstract") or "")
    lower = text.lower()
    return any((t in text) if t.isupper() else (t in lower) for t in CRYPTO_TERMS)


def _query_relevance(entries: List[Dict[str, Any]], query: str) -> List[Dict[str, Any]]:
    """Keep API hits that actually mention the query, not just generic words.

    Uppercase abbreviations (PRESENT, SM4, AES) are matched case-sensitively,
    so the English verb "present" does not count as the cipher name.
    """
    terms: List[Tuple[str, str]] = []
    for raw in re.findall(r"[a-zA-Z0-9\u4e00-\u9fff]+", query):
        if len(raw) < 4:
            continue
        terms.append(("exact", raw) if raw.isupper() else ("lower", raw.lower()))
    if not terms:
        return entries
    minimum = len(terms) if len(terms) <= 3 else max(3, (len(terms) * 3 + 4) // 5)
    kept = []
    for e in entries:
        text = (e.get("title") or "") + " " + (e.get("abstract") or "")
        words = set(re.findall(r"[a-zA-Z0-9\u4e00-\u9fff]+", text))
        lower = {w.lower() for w in words}
        hits = sum(
            1 for kind, term in terms
            if (term in words if kind == "exact" else term in lower)
        )
        if hits >= minimum:
            kept.append(e)
    return kept


def _openalex_abstract(inverted: Optional[Dict[str, List[int]]]) -> str:
    if not inverted:
        return ""
    positions: Dict[int, str] = {}
    for word, idxs in inverted.items():
        for idx in idxs:
            positions[int(idx)] = word
    return " ".join(positions[i] for i in sorted(positions))


def _api_entry(
    source: str,
    title: str,
    authors: str = "",
    year: Optional[int] = None,
    venue: str = "",
    url: str = "",
    abstract: str = "",
    tags: Optional[List[str]] = None,
    slug: Optional[str] = None,
    notes: str = "",
) -> Dict[str, Any]:
    return {
        "slug": slug or f"{source}-{_slugify(title, 80)}",
        "title": title,
        "authors": authors,
        "year": year,
        "venue": venue,
        "category": "inbox",
        "subcategory": "unclassified",
        "abstract": (abstract or "")[:1500],
        "url": url,
        "file_path": None,
        "tags": [source, "inbox", *(tags or [])],
        "status": "draft",
        "notes": notes or f"{source} 自动检索草稿；需人工分类与核验。",
    }


def search_openalex(query: str, limit: int = 10, since: Optional[str] = None) -> List[Dict[str, Any]]:
    """Search OpenAlex (no API key, no captcha)."""
    url = "https://api.openalex.org/works"
    params = {
        "search": query,
        "per-page": max(1, min(limit, 50)),
        "mailto": os.environ.get("OPENALEX_MAILTO", "symagent@example.org"),
    }
    if since:
        params["filter"] = f"from_publication_date:{since}"
    resp = SESSION.get(url, params=params, headers=HEADERS, timeout=40)
    resp.raise_for_status()
    out: List[Dict[str, Any]] = []
    for work in resp.json().get("results", []):
        title = work.get("title") or work.get("display_name") or ""
        if not title:
            continue
        authors = ", ".join(
            (a.get("author") or {}).get("display_name", "")
            for a in (work.get("authorships") or [])
            if (a.get("author") or {}).get("display_name")
        )
        source = (work.get("primary_location") or {}).get("source") or {}
        venue = source.get("display_name", "") if isinstance(source, dict) else ""
        doi = work.get("doi") or ""
        concepts = [
            c.get("display_name", "")
            for c in (work.get("concepts") or [])[:6]
            if c.get("display_name")
        ]
        out.append(
            _api_entry(
                "openalex",
                title=title,
                authors=authors,
                year=work.get("publication_year"),
                venue=venue,
                url=doi or work.get("id", ""),
                abstract=_openalex_abstract(work.get("abstract_inverted_index")),
                tags=concepts,
                slug=f"openalex-{_slugify(title, 80)}",
                notes=(
                    f"OpenAlex 自动检索草稿；引用数 {work.get('cited_by_count', 0)}；"
                    "需人工分类与核验。"
                ),
            )
        )
    return out


def search_crossref(query: str, limit: int = 10, since: Optional[str] = None) -> List[Dict[str, Any]]:
    """Search Crossref metadata (DOI registry, no captcha)."""
    url = "https://api.crossref.org/works"
    params = {
        "query": query,
        "rows": max(1, min(limit, 50)),
        "select": "DOI,title,author,issued,published-print,published-online,created,container-title,URL,abstract,type",
        "mailto": os.environ.get("CROSSREF_MAILTO", "symagent@example.org"),
    }
    if since:
        params["filter"] = f"from-pub-date:{since}"
    resp = SESSION.get(url, params=params, headers=HEADERS, timeout=40)
    resp.raise_for_status()
    out: List[Dict[str, Any]] = []
    for item in (resp.json().get("message") or {}).get("items", []):
        titles = item.get("title") or []
        title = titles[0] if titles else ""
        if not title:
            continue
        authors = ", ".join(
            " ".join(x for x in [a.get("given", ""), a.get("family", "")] if x)
            for a in (item.get("author") or [])
        )
        year = None
        for date_key in ("issued", "published-print", "published-online", "created"):
            parts = ((item.get(date_key) or {}).get("date-parts") or [[None]])[0]
            if parts and parts[0]:
                year = parts[0]
                break
        if year is None:
            continue
        venues = item.get("container-title") or []
        doi = item.get("DOI") or ""
        out.append(
            _api_entry(
                "crossref",
                title=title,
                authors=authors,
                year=year,
                venue=venues[0] if venues else "",
                url=f"https://doi.org/{doi}" if doi else item.get("URL", ""),
                abstract=_strip_tags(item.get("abstract", "")),
                tags=[item.get("type", "")],
                slug=f"crossref-{_slugify(doi or title, 80)}",
                notes="Crossref DOI 元数据草稿；需人工分类与核验。",
            )
        )
    return out


def search_arxiv(query: str, limit: int = 10, since: Optional[str] = None) -> List[Dict[str, Any]]:
    """Search arXiv's public Atom API (no captcha)."""
    url = "https://export.arxiv.org/api/query"
    terms = [
        re.sub(r"[^A-Za-z0-9]", "", t)
        for t in query.split()
        if re.sub(r"[^A-Za-z0-9]", "", t)
    ]
    search_query = "cat:cs.CR"
    if terms:
        search_query += " AND " + " AND ".join(f"all:{t}" for t in terms)
    params = {
        "search_query": search_query,
        "start": 0,
        "max_results": max(1, min(limit, 50)),
        "sortBy": "relevance",
    }
    resp = SESSION.get(url, params=params, headers=HEADERS, timeout=40)
    resp.raise_for_status()
    ns = {"a": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(resp.text)
    out: List[Dict[str, Any]] = []
    for entry in root.findall("a:entry", ns):
        title = " ".join((entry.findtext("a:title", default="", namespaces=ns)).split())
        if not title:
            continue
        authors = ", ".join(
            (a.findtext("a:name", default="", namespaces=ns))
            for a in entry.findall("a:author", ns)
        )
        published = entry.findtext("a:published", default="", namespaces=ns)
        year = int(published[:4]) if published[:4].isdigit() else None
        categories = [c.attrib.get("term", "") for c in entry.findall("a:category", ns)]
        arxiv_id = entry.findtext("a:id", default="", namespaces=ns)
        short_id = arxiv_id.rstrip("/").split("/")[-1]
        short_id = re.sub(r"v\d+$", "", short_id)
        out.append(
            _api_entry(
                "arxiv",
                title=title,
                authors=authors,
                year=year,
                venue="arXiv",
                url=arxiv_id,
                abstract=" ".join((entry.findtext("a:summary", default="", namespaces=ns)).split()),
                tags=categories,
                slug=f"arxiv-{_slugify(short_id, 80)}",
                notes="arXiv API 自动检索草稿；需人工分类与核验。",
            )
        )
    return _filter_since(out, since)


def search_dblp(query: str, limit: int = 10, since: Optional[str] = None) -> List[Dict[str, Any]]:
    """Search DBLP's public JSON API.

    DBLP currently serves an anti-bot page to some clients; this function is
    kept for manual use but is not part of ``ALL_SOURCES``.
    """
    url = "https://dblp.org/search/publ/api"
    params = {"q": query, "format": "json", "h": max(1, min(limit, 50))}
    resp = SESSION.get(url, params=params, headers=HEADERS, timeout=40)
    resp.raise_for_status()
    hits = (((resp.json().get("result") or {}).get("hits") or {}).get("hit") or [])
    out: List[Dict[str, Any]] = []
    for hit in hits:
        info = hit.get("info") or {}
        title = info.get("title", "")
        if not title:
            continue
        raw_authors = ((info.get("authors") or {}).get("author") or [])
        if isinstance(raw_authors, dict):
            raw_authors = [raw_authors]
        authors = ", ".join(
            a.get("text", "") if isinstance(a, dict) else str(a)
            for a in raw_authors
        )
        year = info.get("year")
        out.append(
            _api_entry(
                "dblp",
                title=title,
                authors=authors,
                year=int(year) if str(year).isdigit() else None,
                venue=info.get("venue", ""),
                url=info.get("ee") or info.get("url") or "",
                abstract="",
                tags=[info.get("type", "")],
                slug=f"dblp-{_slugify(title, 80)}",
                notes="DBLP 自动检索草稿；需人工分类与核验。",
            )
        )
    return _filter_since(out, since)


def search_github(query: str, limit: int = 10, since: Optional[str] = None) -> List[Dict[str, Any]]:
    """Search GitHub repositories; useful when paper pages are blocked."""
    url = "https://api.github.com/search/repositories"
    headers = {
        **HEADERS,
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    q = query
    if since:
        q = f"{query} pushed:>={since}"
    params = {"q": q, "sort": "stars", "order": "desc", "per_page": max(1, min(limit, 30))}
    resp = SESSION.get(url, headers=headers, params=params, timeout=40)
    if resp.status_code == 403:
        raise RuntimeError(
            "GitHub API rate limit or access denied; set GITHUB_TOKEN to raise the limit"
        )
    resp.raise_for_status()
    items = resp.json().get("items", [])
    out: List[Dict[str, Any]] = []
    for repo in items:
        owner = (repo.get("owner") or {}).get("login", "unknown")
        name = repo.get("name", "repo")
        year = int((repo.get("created_at") or "1970-01-01")[:4])
        topics = repo.get("topics") or []
        license_info = repo.get("license") or {}
        out.append(
            {
                "slug": f"github-{_slugify(owner)}-{_slugify(name)}",
                "title": f"{owner}/{name}",
                "authors": owner,
                "year": year,
                "venue": "GitHub",
                "category": "tool",
                "subcategory": "github",
                "abstract": (repo.get("description") or "")[:1200],
                "url": repo.get("html_url", ""),
                "file_path": None,
                "tags": ["github", "repository", *topics[:8]],
                "status": "draft",
                "notes": (
                    f"stars={repo.get('stargazers_count', 0)}; "
                    f"updated={(repo.get('updated_at') or '')[:10]}; "
                    f"license={license_info.get('spdx_id') or 'unknown'}; "
                    "GitHub 检索候选，需检查许可证与可用性。"
                ),
            }
        )
    return out


def promote_paper(
    slug: str,
    category: str = "1.1",
    subcategory: str = "A",
    status: str = "indexed",
) -> Dict[str, Any]:
    """Move a draft from inbox/github into user.yaml with a real category.

    The paper keeps its slug and all bibliographic fields.  If it is already in
    user.yaml, it is updated in place.
    """
    slug = (slug or "").strip()
    if not slug:
        raise ValueError("slug is required")

    for path in (INBOX_PATH, GITHUB_PATH, USER_PATH):
        papers = _load_papers(path)
        for idx, entry in enumerate(papers):
            if str(entry.get("slug")) != slug:
                continue
            tags = [t for t in (entry.get("tags") or []) if t != "inbox"]
            notes = (entry.get("notes") or "").replace(
                "需人工分类与核验", "已分类，仍需核验原文"
            ).replace("自动检索草稿", "自动检索条目")
            entry["notes"] = notes
            if path == USER_PATH:
                entry["category"] = category
                entry["subcategory"] = subcategory
                entry["status"] = status
                entry["tags"] = tags
                papers[idx] = entry
                _write_papers(path, papers)
                return entry
            papers.pop(idx)
            _write_papers(path, papers)
            return add_paper(
                title=entry.get("title", ""),
                authors=entry.get("authors", ""),
                year=entry.get("year"),
                venue=entry.get("venue", ""),
                url=entry.get("url", ""),
                category=category,
                subcategory=subcategory,
                abstract=entry.get("abstract", ""),
                tags=tags,
                notes=entry.get("notes", ""),
                slug=slug,
                status=status,
            )
    raise ValueError(f"paper not found in inbox/github/user: {slug}")


def remove_paper(slug: str) -> Dict[str, Any]:
    """Remove a paper from user/inbox/github YAML and return the removed entry."""
    slug = (slug or "").strip()
    if not slug:
        raise ValueError("slug is required")
    for path in (USER_PATH, INBOX_PATH, GITHUB_PATH):
        papers = _load_papers(path)
        for idx, entry in enumerate(papers):
            if str(entry.get("slug")) == slug:
                removed = papers.pop(idx)
                _write_papers(path, papers)
                return removed
    raise ValueError(f"paper not found in user/inbox/github: {slug}")


def _append_drafts(path: Path, entries: List[Dict[str, Any]], dry_run: bool = False) -> int:
    papers = _load_papers(path)
    slugs, urls, titles = _existing_index()
    for p in papers:
        if p.get("slug"):
            slugs.add(str(p["slug"]))
        if p.get("url"):
            urls.add(str(p["url"]))
        if p.get("title"):
            titles.add(_norm_title(str(p["title"])))
    added = 0
    for entry in entries:
        slug = str(entry.get("slug") or "")
        url = str(entry.get("url") or "")
        norm_url = _norm_url(url)
        title = _norm_title(str(entry.get("title") or ""))
        if (slug and slug in slugs) or (norm_url and norm_url in urls) or (title and title in titles):
            continue
        papers.append(entry)
        if slug:
            slugs.add(slug)
        if norm_url:
            urls.add(norm_url)
        if title:
            titles.add(title)
        added += 1
    if added and not dry_run:
        _write_papers(path, papers)
    return added


def prune_draft_duplicates(dry_run: bool = False) -> Dict[str, Any]:
    """Remove auto-generated drafts already represented in the KB.

    ``user.yaml`` and the curated/seed files are authoritative, so duplicate
    entries in ``inbox.yaml`` / ``github.yaml`` are safe to drop by normalized
    title, URL or slug.  Unique drafts are always kept.
    """
    authoritative_slugs: set[str] = set()
    authoritative_urls: set[str] = set()
    authoritative_titles: set[str] = set()
    for path in sorted(LIT_DIR.glob("*.yaml")):
        if path in (INBOX_PATH, GITHUB_PATH):
            continue
        try:
            papers = _load_papers(path)
        except Exception:
            continue
        for paper in papers:
            if paper.get("slug"):
                authoritative_slugs.add(str(paper["slug"]))
            if paper.get("url"):
                authoritative_urls.add(_norm_url(str(paper["url"])))
            if paper.get("title"):
                authoritative_titles.add(_norm_title(str(paper["title"])))

    report: Dict[str, Any] = {"dry_run": dry_run, "removed": 0, "removed_slugs": [], "files": {}}
    seen_slugs = set(authoritative_slugs)
    seen_urls = set(authoritative_urls)
    seen_titles = set(authoritative_titles)
    for path in (INBOX_PATH, GITHUB_PATH):
        papers = _load_papers(path)
        kept: List[Dict[str, Any]] = []
        removed: List[str] = []
        for paper in papers:
            slug = str(paper.get("slug") or "")
            url = _norm_url(str(paper.get("url") or ""))
            title = _norm_title(str(paper.get("title") or ""))
            duplicate = (
                (slug and slug in seen_slugs)
                or (url and url in seen_urls)
                or (title and title in seen_titles)
            )
            if duplicate:
                removed.append(slug or title or url)
                continue
            kept.append(paper)
            if slug:
                seen_slugs.add(slug)
            if url:
                seen_urls.add(url)
            if title:
                seen_titles.add(title)
        if removed:
            report["files"][path.name] = {"kept": len(kept), "removed": len(removed)}
            report["removed"] += len(removed)
            report["removed_slugs"].extend(removed)
            if not dry_run:
                _write_papers(path, kept)
    return report


SOURCE_FUNCS: Dict[str, Callable[..., List[Dict[str, Any]]]] = {
    "eprint": search_eprint,
    "github": search_github,
    "openalex": search_openalex,
    "crossref": search_crossref,
    "arxiv": search_arxiv,
    "dblp": search_dblp,
}

# DBLP is intentionally not in the default set: it currently returns an
# anti-bot page ("Making sure you're not a bot!").  We do not bypass that.
ALL_SOURCES = ["eprint", "openalex", "crossref", "arxiv", "github"]
# Historical backfill asks every paper source explicitly, including DBLP.
# DBLP failures are recorded in the report rather than hidden or bypassed.
BACKFILL_SOURCES = ["eprint", "openalex", "crossref", "arxiv", "dblp"]


def _selected_sources(sources: str) -> List[str]:
    value = (sources or "both").strip().lower()
    if value == "both":
        return ["eprint", "github"]
    if value == "all":
        return list(ALL_SOURCES)
    return [x.strip().lower() for x in value.split(",") if x.strip()]


def auto_update(
    queries: Optional[List[str]] = None,
    limit: int = 10,
    sources: str = "both",
    require: Optional[List[str]] = None,
    dry_run: bool = False,
    since: Optional[str] = None,
    until: Optional[str] = None,
) -> Dict[str, Any]:
    """Search configured sources and append deduplicated drafts to inbox files.

    ``both`` keeps the original ePrint + GitHub behaviour.  ``all`` uses the
    public OpenAlex / Crossref / arXiv APIs as well.  These APIs are the
    legitimate alternative to scraping pages that present human verification.
    """
    queries = [q.strip() for q in (queries or DEFAULT_QUERIES) if q and q.strip()]
    selected = _selected_sources(sources)
    report: Dict[str, Any] = {
        "queries": queries,
        "sources": selected,
        "require": require or [],
        "dry_run": dry_run,
        "since": since,
        "until": until,
        "added": {s: 0 for s in selected},
        "errors": [],
    }

    for source in selected:
        func = SOURCE_FUNCS.get(source)
        if func is None:
            report["errors"].append({"source": source, "error": "unknown source"})
            continue
        entries: List[Dict[str, Any]] = []
        for q in queries:
            try:
                if source == "eprint":
                    entries.extend(func(q, limit=limit, require=require, since=since))
                elif source == "github":
                    entries.extend(func(q, limit=limit, since=since))
                else:
                    entries.extend(_query_relevance(func(q, limit=limit, since=since), q))
            except Exception as exc:  # network / rate limit / HTML change
                report["errors"].append({"source": source, "query": q, "error": str(exc)})
        entries = _filter_until(entries, until)
        entries = _filter_require(entries, require)
        if source not in ("eprint", "github"):
            entries = [e for e in entries if _looks_crypto(e)]
        if entries:
            path = GITHUB_PATH if source == "github" else INBOX_PATH
            added = _append_drafts(path, entries, dry_run=dry_run)
            report["added"][source] = added
            report[f"{source}_added"] = added

    report["eprint_added"] = report["added"].get("eprint", 0)
    report["github_added"] = report["added"].get("github", 0)
    return report


def backfill(
    start_year: int = 2024,
    end_year: Optional[int] = None,
    queries: Optional[List[str]] = None,
    limit: int = 8,
    require: Optional[List[str]] = None,
    dry_run: bool = False,
    prune: bool = False,
    sources: Optional[str] = None,
) -> Dict[str, Any]:
    """Search ePrint/OpenAlex/Crossref/arXiv/DBLP for a historical window.

    Results are deduplicated against all existing YAML files and written to the
    draft inbox.  ``prune=True`` first removes auto-drafts that duplicate an
    authoritative entry.  Nothing is marked verified by this function.
    """
    if end_year is None:
        end_year = dt.date.today().year
    if end_year < start_year:
        raise ValueError("end_year must be >= start_year")
    prune_report: Optional[Dict[str, Any]] = None
    if prune:
        prune_report = prune_draft_duplicates(dry_run=dry_run)
    report = auto_update(
        queries=queries,
        limit=limit,
        sources=sources or ",".join(BACKFILL_SOURCES),
        require=require,
        dry_run=dry_run,
        since=f"{start_year}-01-01",
        until=f"{end_year}-12-31",
    )
    report["backfill"] = {"start_year": start_year, "end_year": end_year}
    if prune_report is not None:
        report["prune"] = prune_report
    return report
