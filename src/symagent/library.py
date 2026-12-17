"""Full-text PDF library and knowledge-card approval workflow.

Adds the literature-reading side of the agent platform:

* PDF ingestion with per-page text extraction (``pypdf`` optional);
* page-level keyword search and restricted page range reading;
* knowledge cards with pending/approved/rejected status and revision history.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .config import DATA_DIR
from .db import jdump, jload, query, query_one, utcnow


def _require_pypdf():
    try:
        import pypdf  # type: ignore
    except Exception as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "pypdf is required for PDF ingestion; install with `pip install pypdf`"
        ) from exc
    return pypdf


def extract_pdf_pages(path: Path | str) -> List[str]:
    pypdf = _require_pypdf()
    reader = pypdf.PdfReader(str(path))
    pages: List[str] = []
    for page in reader.pages:
        try:
            pages.append(page.extract_text() or "")
        except Exception:
            pages.append("")
    return pages


def _doc_public(row: sqlite3.Row | Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    item["approved_cards"] = int(item.get("approved_cards") or 0)
    return item


def ingest_pdf(
    conn: sqlite3.Connection,
    path: Path | str,
    *,
    title: Optional[str] = None,
    authors: Optional[str] = None,
    topic: Optional[str] = None,
    year: Optional[int] = None,
    data_dir: Optional[Path | str] = None,
    max_pages: int = 500,
) -> Dict[str, Any]:
    src = Path(path)
    if not src.is_file():
        raise ValueError(f"PDF not found: {path}")
    raw = src.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    existing = query_one(conn, "SELECT * FROM pdf_documents WHERE sha256=?", (digest,))
    if existing:
        return {"ok": True, "duplicate": True, "document": _doc_public(existing)}
    pages = extract_pdf_pages(src)[:max_pages]
    store_root = Path(data_dir or DATA_DIR) / "library" / digest
    store_root.mkdir(parents=True, exist_ok=True)
    stored = store_root / "original.pdf"
    if not stored.exists():
        shutil.copy2(src, stored)
    cur = conn.execute(
        "INSERT INTO pdf_documents (sha256,filename,title,authors,topic,year,page_count,storage_path,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (
            digest, src.name, title or src.stem, authors or "", topic or "",
            int(year) if year is not None else None, len(pages), str(stored), utcnow(),
        ),
    )
    doc_id = int(cur.lastrowid)
    conn.executemany(
        "INSERT INTO pdf_pages (doc_id,page_no,text) VALUES (?,?,?)",
        [(doc_id, i + 1, text) for i, text in enumerate(pages)],
    )
    conn.commit()
    row = query_one(conn, "SELECT * FROM pdf_documents WHERE id=?", (doc_id,))
    return {"ok": True, "duplicate": False, "document": _doc_public(row), "pages": len(pages)}


def list_documents(conn: sqlite3.Connection, *, topic: Optional[str] = None,
                   limit: int = 100) -> List[Dict[str, Any]]:
    sql = (
        "SELECT d.*, (SELECT COUNT(*) FROM knowledge_cards c "
        "WHERE c.doc_id=d.id AND c.status='approved') AS approved_cards "
        "FROM pdf_documents d"
    )
    params: list = []
    if topic:
        sql += " WHERE d.topic=?"
        params.append(topic)
    sql += " ORDER BY d.id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [_doc_public(r) for r in query(conn, sql, params)]


def get_document(conn: sqlite3.Connection, ident: Any) -> Optional[Dict[str, Any]]:
    if isinstance(ident, int) or str(ident).isdigit():
        row = query_one(conn, "SELECT * FROM pdf_documents WHERE id=?", (int(ident),))
    else:
        row = query_one(conn, "SELECT * FROM pdf_documents WHERE sha256=? OR title=?",
                        (str(ident), str(ident)))
    return dict(row) if row else None


def _excerpt(text: str, needle: str, radius: int = 90) -> str:
    low = text.lower()
    idx = low.find(needle.lower())
    if idx < 0:
        return text[: radius * 2]
    start = max(0, idx - radius)
    end = min(len(text), idx + len(needle) + radius)
    return text[start:end].replace("\n", " ")


def search_pages(
    conn: sqlite3.Connection,
    query_text: str,
    *,
    doc_id: Optional[int] = None,
    limit: int = 20,
    approved_only: bool = False,
) -> List[Dict[str, Any]]:
    q = (query_text or "").strip()
    if not q:
        return []
    terms = [t for t in q.split() if t]
    sql = (
        "SELECT p.doc_id, p.page_no, p.text, d.title, d.topic, d.filename "
        "FROM pdf_pages p JOIN pdf_documents d ON d.id=p.doc_id WHERE 1=1"
    )
    params: list = []
    if doc_id is not None:
        sql += " AND p.doc_id=?"
        params.append(int(doc_id))
    if approved_only:
        sql += " AND EXISTS (SELECT 1 FROM knowledge_cards c WHERE c.doc_id=d.id AND c.status='approved')"
    for term in terms:
        sql += " AND lower(p.text) LIKE ?"
        params.append(f"%{term.lower()}%")
    rows = query(conn, sql + " ORDER BY p.doc_id, p.page_no", params)
    hits: List[Dict[str, Any]] = []
    for row in rows:
        text = row["text"] or ""
        score = sum(text.lower().count(t.lower()) for t in terms)
        hits.append({
            "doc_id": row["doc_id"],
            "title": row["title"],
            "topic": row["topic"],
            "page": row["page_no"],
            "score": score,
            "excerpt": _excerpt(text, terms[0] if terms else q),
        })
    hits.sort(key=lambda h: (-h["score"], h["doc_id"], h["page"]))
    return hits[: max(1, int(limit))]


def read_pages(
    conn: sqlite3.Connection,
    doc_id: int,
    *,
    page_start: int = 1,
    page_end: Optional[int] = None,
    max_chars: int = 12_000,
) -> Dict[str, Any]:
    doc = query_one(conn, "SELECT * FROM pdf_documents WHERE id=?", (int(doc_id),))
    if not doc:
        return {"ok": False, "error": "document not found"}
    start = max(1, int(page_start or 1))
    total = int(doc["page_count"] or 0)
    end = int(page_end) if page_end else min(total, start + 2)
    end = max(start, min(end, total if total else end))
    rows = query(
        conn,
        "SELECT page_no,text FROM pdf_pages WHERE doc_id=? AND page_no BETWEEN ? AND ? "
        "ORDER BY page_no",
        (int(doc_id), start, end),
    )
    parts = []
    used = 0
    for row in rows:
        chunk = f"## page {row['page_no']}\n\n{(row['text'] or '').strip()}\n\n"
        if used + len(chunk) > max_chars:
            chunk = chunk[: max(0, max_chars - used)]
        parts.append(chunk)
        used += len(chunk)
        if used >= max_chars:
            break
    return {
        "ok": True,
        "document": {
            "id": doc["id"], "title": doc["title"], "authors": doc["authors"],
            "topic": doc["topic"], "year": doc["year"], "sha256": doc["sha256"],
        },
        "page_start": start,
        "page_end": end,
        "page_count": total,
        "text": "".join(parts),
        "truncated": used >= max_chars,
    }


def _card_public(row: sqlite3.Row | Dict[str, Any]) -> Dict[str, Any]:
    item = dict(row)
    item["pages"] = jload(item.get("pages"), item.get("pages")) if isinstance(item.get("pages"), str) else item.get("pages")
    return item


def _insert_revision(conn: sqlite3.Connection, card_key: str, version: int,
                     title: str, body: str, pages: Any, status: str,
                     reviewer: Optional[str] = None, review_note: Optional[str] = None,
                     digest: Optional[str] = None) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO knowledge_card_revisions "
        "(card_key,version,title,body,pages,status,reviewer,review_note,digest,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            card_key, int(version), title, body,
            pages if isinstance(pages, str) else jdump(pages or []),
            status, reviewer, review_note, digest or hashlib.sha256(body.encode("utf-8")).hexdigest(),
            utcnow(),
        ),
    )


def add_card(
    conn: sqlite3.Connection,
    card_key: str,
    title: str,
    body: str,
    *,
    doc_id: Optional[int] = None,
    paper_slug: Optional[str] = None,
    pages: Optional[Sequence[int]] = None,
    topic: Optional[str] = None,
    status: str = "pending",
    reviewer: Optional[str] = None,
    review_note: Optional[str] = None,
) -> Dict[str, Any]:
    key = str(card_key).strip()
    if not key or not str(title).strip() or not str(body).strip():
        raise ValueError("card_key, title and body are required")
    if doc_id is not None and not query_one(conn, "SELECT id FROM pdf_documents WHERE id=?", (int(doc_id),)):
        raise ValueError(f"pdf document not found: {doc_id}")
    existing = query_one(conn, "SELECT * FROM knowledge_cards WHERE card_key=?", (key,))
    version = int(existing["version"]) + 1 if existing else 1
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    pages_list = list(pages or [])
    now = utcnow()
    if existing:
        conn.execute(
            "UPDATE knowledge_cards SET title=?,body=?,pages=?,topic=?,doc_id=?,paper_slug=?,"
            "status=?,version=?,reviewer=?,review_note=?,digest=?,updated_at=? WHERE card_key=?",
            (title, body, jdump(pages_list), topic, doc_id, paper_slug, status,
             version, reviewer, review_note, digest, now, key),
        )
    else:
        conn.execute(
            "INSERT INTO knowledge_cards (card_key,doc_id,paper_slug,title,body,pages,topic,"
            "status,version,reviewer,review_note,digest,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (key, doc_id, paper_slug, title, body, jdump(pages_list), topic,
             status, version, reviewer, review_note, digest, now, now),
        )
    _insert_revision(conn, key, version, title, body, pages_list, status,
                     reviewer, review_note, digest)
    conn.commit()
    row = query_one(conn, "SELECT * FROM knowledge_cards WHERE card_key=?", (key,))
    return {"ok": True, "card": _card_public(row)}


def review_card(conn: sqlite3.Connection, card_key: str, decision: str, *,
                reviewer: str = "human", note: str = "") -> Dict[str, Any]:
    if decision not in ("approved", "rejected", "pending"):
        raise ValueError("decision must be approved/rejected/pending")
    row = query_one(conn, "SELECT * FROM knowledge_cards WHERE card_key=?", (str(card_key),))
    if not row:
        return {"ok": False, "error": "card not found"}
    now = utcnow()
    conn.execute(
        "UPDATE knowledge_cards SET status=?,reviewer=?,review_note=?,updated_at=? WHERE card_key=?",
        (decision, reviewer, note, now, str(card_key)),
    )
    conn.execute(
        "UPDATE knowledge_card_revisions SET status=?,reviewer=?,review_note=? "
        "WHERE card_key=? AND version=?",
        (decision, reviewer, note, str(card_key), int(row["version"])),
    )
    conn.commit()
    updated = query_one(conn, "SELECT * FROM knowledge_cards WHERE card_key=?", (str(card_key),))
    return {"ok": True, "card": _card_public(updated)}


def list_cards(conn: sqlite3.Connection, *, status: Optional[str] = None,
               topic: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM knowledge_cards WHERE 1=1"
    params: list = []
    if status:
        sql += " AND status=?"
        params.append(status)
    if topic:
        sql += " AND topic=?"
        params.append(topic)
    sql += " ORDER BY updated_at DESC, id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    return [_card_public(r) for r in query(conn, sql, params)]


def get_card(conn: sqlite3.Connection, card_key: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM knowledge_cards WHERE card_key=?", (str(card_key),))
    if not row:
        return None
    item = _card_public(row)
    item["revisions"] = [
        dict(r) for r in query(
            conn,
            "SELECT id,card_key,version,title,status,reviewer,review_note,digest,created_at "
            "FROM knowledge_card_revisions WHERE card_key=? ORDER BY version DESC",
            (str(card_key),),
        )
    ]
    return item


def card_history(conn: sqlite3.Connection, card_key: str) -> List[Dict[str, Any]]:
    return [
        dict(r) for r in query(
            conn,
            "SELECT * FROM knowledge_card_revisions WHERE card_key=? ORDER BY version DESC",
            (str(card_key),),
        )
    ]
