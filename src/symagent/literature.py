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
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote_plus

import requests
import yaml
from bs4 import BeautifulSoup

from .config import KB_DIR

LIT_DIR = KB_DIR / "literature"
USER_PATH = LIT_DIR / "user.yaml"
INBOX_PATH = LIT_DIR / "inbox.yaml"
GITHUB_PATH = LIT_DIR / "github.yaml"

DEFAULT_QUERIES = [
    "symmetric cryptanalysis",
    "differential cryptanalysis",
    "linear cryptanalysis",
    "automatic cryptanalysis",
    "LLM cryptanalysis",
]
HEADERS = {"User-Agent": "Mozilla/5.0 (SymAgent literature updater)"}


def _slugify(text: str, limit: int = 60) -> str:
    text = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", "-", text.lower()).strip("-")
    return text[:limit] or "paper"


def _norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", title or "").strip().lower()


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
                urls.add(str(p["url"]))
            if p.get("title"):
                titles.add(_norm_title(str(p["title"])))
    return slugs, urls, titles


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

    if url and url in urls:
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


def search_eprint(query: str, limit: int = 10, require: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    entries = [_eprint_entry(p) for p in _parse_eprint_results(query, limit)]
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


def search_github(query: str, limit: int = 10) -> List[Dict[str, Any]]:
    """Search GitHub repositories; useful when paper pages are blocked."""
    url = "https://api.github.com/search/repositories"
    headers = {
        **HEADERS,
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    params = {"q": query, "sort": "stars", "order": "desc", "per_page": max(1, min(limit, 30))}
    resp = requests.get(url, headers=headers, params=params, timeout=40)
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
            if path == USER_PATH:
                entry["category"] = category
                entry["subcategory"] = subcategory
                entry["status"] = status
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
                tags=entry.get("tags") or [],
                notes=entry.get("notes", ""),
                slug=slug,
                status=status,
            )
    raise ValueError(f"paper not found in inbox/github/user: {slug}")


def _append_drafts(path: Path, entries: List[Dict[str, Any]]) -> int:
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
        title = _norm_title(str(entry.get("title") or ""))
        if (slug and slug in slugs) or (url and url in urls) or (title and title in titles):
            continue
        papers.append(entry)
        if slug:
            slugs.add(slug)
        if url:
            urls.add(url)
        if title:
            titles.add(title)
        added += 1
    if added:
        _write_papers(path, papers)
    return added


def auto_update(
    queries: Optional[List[str]] = None,
    limit: int = 10,
    sources: str = "both",
    require: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Search ePrint/GitHub and append deduplicated drafts to inbox files."""
    queries = [q.strip() for q in (queries or DEFAULT_QUERIES) if q and q.strip()]
    sources = (sources or "both").lower()
    report: Dict[str, Any] = {
        "queries": queries,
        "sources": sources,
        "require": require or [],
        "eprint_added": 0,
        "github_added": 0,
        "errors": [],
    }

    if sources in ("eprint", "both"):
        entries: List[Dict[str, Any]] = []
        for q in queries:
            try:
                entries.extend(search_eprint(q, limit=limit, require=require))
            except Exception as exc:  # network / captcha / HTML change
                report["errors"].append({"source": "eprint", "query": q, "error": str(exc)})
        if entries:
            report["eprint_added"] = _append_drafts(INBOX_PATH, entries)

    if sources in ("github", "both"):
        entries = []
        for q in queries:
            try:
                entries.extend(search_github(q, limit=limit))
            except Exception as exc:
                report["errors"].append({"source": "github", "query": q, "error": str(exc)})
        if entries:
            report["github_added"] = _append_drafts(GITHUB_PATH, entries)

    return report
