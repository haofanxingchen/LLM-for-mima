from __future__ import annotations

import re
import sqlite3
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

from .config import KB_DIR
from .db import jdump, jload, query, query_one


def _load(path: Path) -> Dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


def _load_aliases() -> Dict[str, str]:
    """Return duplicate-slug -> canonical-slug mappings.

    Aliases let the YAML sources retain provenance without ingesting the same
    paper twice.  They are also used to remap benchmark ``source_slug`` values.
    """
    path = KB_DIR / "literature" / "aliases.yaml"
    if not path.exists():
        return {}
    doc = _load(path)
    raw = doc.get("aliases") or {}
    if not isinstance(raw, dict):
        return {}
    return {
        str(alias): str(canonical)
        for alias, canonical in raw.items()
        if alias and canonical and str(alias) != str(canonical)
    }


def _load_enrichment() -> Dict[str, Dict[str, Any]]:
    """Merge bibliographic overrides from all enrichment layers.

    ``enrichment.yaml`` (Crossref/OpenAlex) takes precedence; additional layers
    such as ``eprint-abstracts.yaml`` (official ePrint abstract pages fetched by
    ``scripts/fetch_eprint_abstracts.py``) fill any fields still missing.
    """
    merged: Dict[str, Dict[str, Any]] = {}
    for name in ("enrichment.yaml", "eprint-abstracts.yaml", "arxiv-enrichment.yaml",
                 "url-fixes.yaml", "classification.yaml"):
        path = KB_DIR / "literature" / name
        if not path.exists():
            continue
        doc = _load(path)
        raw = doc.get("overrides") or []
        if not isinstance(raw, list):
            continue
        for item in raw:
            if not isinstance(item, dict) or not item.get("slug"):
                continue
            slug = str(item["slug"])
            bucket = merged.setdefault(slug, {})
            for key, value in item.items():
                if key == "slug" or value in (None, ""):
                    continue
                if key == "abstract":
                    # Prefer the longest verified abstract across layers.
                    if len(str(value)) > len(str(bucket.get(key) or "")):
                        bucket[key] = value
                elif key in ("category", "subcategory"):
                    # Explicit classification layer wins regardless of order.
                    if name == "classification.yaml" or not bucket.get(key):
                        bucket[key] = value
                elif not bucket.get(key):
                    bucket[key] = value
    return merged


def _upsert(conn: sqlite3.Connection, table: str, key: str, row: Dict[str, Any]) -> None:
    cols = list(row.keys())
    placeholders = ", ".join(["?"] * len(cols))
    update = ", ".join(f"{c}=excluded.{c}" for c in cols if c != key)
    sql = (
        f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders}) "
        f"ON CONFLICT({key}) DO UPDATE SET {update}"
    )
    conn.execute(sql, [row[c] for c in cols])


def ingest_ciphers(conn: sqlite3.Connection) -> int:
    from . import lifecycle as _lifecycle

    count = 0
    for path in sorted((KB_DIR / "ciphers").glob("*.yaml")):
        doc = _load(path)
        cipher = doc.get("cipher")
        if not cipher:
            continue
        slug = cipher["slug"]
        lc = _lifecycle.resolve_cipher_lifecycle(
            slug,
            explicit_status=cipher.get("lifecycle_status"),
            explicit_note=cipher.get("lifecycle_note"),
            year=cipher.get("year"),
        )
        row = {
            "slug": slug,
            "name": cipher.get("name", slug),
            "family": cipher.get("family"),
            "structure": cipher.get("structure"),
            "block_bits": cipher.get("block_bits"),
            "key_bits": cipher.get("key_bits"),
            "rounds": cipher.get("rounds"),
            "year": cipher.get("year"),
            "standard": cipher.get("standard"),
            "description": cipher.get("description"),
            "spec_json": jdump(cipher.get("spec", {})),
            "lifecycle_status": lc["lifecycle_status"],
            "lifecycle_note": lc["lifecycle_note"],
            "verified": 1 if cipher.get("verified", False) else 0,
        }
        _upsert(conn, "ciphers", "slug", row)

        conn.execute("DELETE FROM cipher_variants WHERE cipher_slug=?", (slug,))
        for v in doc.get("variants", []):
            conn.execute(
                "INSERT INTO cipher_variants (cipher_slug,name,block_bits,key_bits,rounds,notes) "
                "VALUES (?,?,?,?,?,?)",
                (
                    slug,
                    v.get("name"),
                    v.get("block_bits"),
                    v.get("key_bits"),
                    v.get("rounds"),
                    v.get("notes"),
                ),
            )

        conn.execute("DELETE FROM components WHERE cipher_slug=?", (slug,))
        for c in doc.get("components", []):
            conn.execute(
                "INSERT INTO components (cipher_slug,kind,name,spec_json,properties_json,source) "
                "VALUES (?,?,?,?,?,?)",
                (
                    slug,
                    c.get("kind", "component"),
                    c.get("name", "unnamed"),
                    jdump(c.get("spec", {})),
                    jdump(c.get("properties", {})),
                    c.get("source"),
                ),
            )

        conn.execute("DELETE FROM test_vectors WHERE cipher_slug=?", (slug,))
        for tv in doc.get("test_vectors", []):
            conn.execute(
                "INSERT INTO test_vectors "
                "(cipher_slug,variant,key_hex,plaintext_hex,ciphertext_hex,iv_hex,counter,"
                "source,verified,notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    slug,
                    tv.get("variant"),
                    tv.get("key_hex"),
                    tv.get("plaintext_hex"),
                    tv.get("ciphertext_hex"),
                    tv.get("iv_hex") or tv.get("nonce_hex"),
                    int(tv.get("counter", 0) or 0),
                    tv.get("source"),
                    1 if tv.get("verified", False) else 0,
                    tv.get("notes"),
                ),
            )
        count += 1
    return count


def ingest_standards(conn: sqlite3.Connection) -> int:
    path = KB_DIR / "standards" / "standards.yaml"
    if not path.exists():
        return 0
    doc = _load(path)
    count = 0
    for s in doc.get("standards", []):
        row = {
            "slug": s["slug"],
            "standard_id": s.get("standard_id"),
            "title": s["title"],
            "organization": s.get("organization"),
            "year": s.get("year"),
            "status": s.get("status"),
            "algorithms": jdump(s.get("algorithms", [])),
            "scope": s.get("scope"),
            "url": s.get("url"),
            "verified": 1 if s.get("verified", False) else 0,
            "notes": s.get("notes"),
        }
        _upsert(conn, "standards", "slug", row)
        count += 1
    return count


def ingest_literature(conn: sqlite3.Connection) -> int:
    aliases = _load_aliases()
    records: List[Dict[str, Any]] = []
    for path in sorted((KB_DIR / "literature").glob("*.yaml")):
        doc = _load(path)
        for paper in doc.get("papers", []):
            records.append(dict(paper))
    by_slug = {str(p["slug"]): p for p in records}

    # Merge missing bibliographic fields from aliases into the canonical
    # record.  Existing canonical fields always win.
    for alias, canonical in aliases.items():
        duplicate = by_slug.get(alias)
        target = by_slug.get(canonical)
        if not duplicate or not target:
            continue
        for field in (
            "authors", "year", "venue", "abstract", "url", "file_path",
            "category", "subcategory", "status", "notes",
        ):
            if not target.get(field) and duplicate.get(field):
                target[field] = duplicate[field]
        tags = list(target.get("tags") or [])
        for tag in duplicate.get("tags") or []:
            if tag not in tags:
                tags.append(tag)
        target["tags"] = tags

    enrichment = _load_enrichment()
    for p in records:
        override = enrichment.get(str(p["slug"]))
        if not override:
            continue
        for field in ("authors", "year", "venue", "abstract", "url", "file_path"):
            if not override.get(field):
                continue
            if field == "abstract":
                if len(str(override[field])) > len(str(p.get(field) or "")):
                    p[field] = override[field]
            elif not p.get(field):
                p[field] = override[field]
        for field in ("category", "subcategory"):
            if override.get(field):
                p[field] = override[field]

    count = 0
    for p in records:
        slug = str(p["slug"])
        if slug in aliases and aliases[slug] in by_slug:
            continue
        row = {
            "slug": slug,
            "title": p["title"],
            "authors": p.get("authors"),
            "year": p.get("year"),
            "venue": p.get("venue"),
            "category": p.get("category"),
            "subcategory": p.get("subcategory"),
            "abstract": p.get("abstract") or p.get("notes"),
            "url": p.get("url"),
            "file_path": p.get("file_path"),
            "tags": jdump(p.get("tags", [])),
            "status": p.get("status", "seed"),
            "notes": p.get("notes"),
        }
        _upsert(conn, "papers", "slug", row)
        count += 1
    return count


def ingest_benchmarks(conn: sqlite3.Connection) -> int:
    # Seed benchmarks are refreshed atomically.  Manual/experimental attack
    # records should go into a separate table in a future migration.
    conn.execute("DELETE FROM attacks")
    aliases = _load_aliases()
    count = 0
    for path in sorted((KB_DIR / "benchmarks").glob("*.yaml")):
        doc = _load(path)
        for a in doc.get("attacks", []):
            source_slug = a.get("source_slug")
            if source_slug is not None:
                source_slug = aliases.get(str(source_slug), source_slug)
            conn.execute(
                "INSERT INTO attacks "
                "(cipher_slug,variant,attack_type,model,access_model,balanced_bits,"
                "distinguisher_rounds,rounds_broken,total_rounds,time_log2,data_log2,"
                "memory_log2,probability_log2,source_slug,year,verified,notes) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    a.get("cipher_slug"),
                    a.get("variant"),
                    a.get("attack_type"),
                    a.get("model"),
                    a.get("access_model"),
                    a.get("balanced_bits"),
                    a.get("distinguisher_rounds"),
                    a.get("rounds_broken"),
                    a.get("total_rounds"),
                    a.get("time_log2"),
                    a.get("data_log2"),
                    a.get("memory_log2"),
                    a.get("probability_log2"),
                    source_slug,
                    a.get("year"),
                    1 if a.get("verified", False) else 0,
                    a.get("notes"),
                ),
            )
            count += 1
    # Derived-field overlays: keep collected.yaml untouched and record only
    # high-confidence fields extracted from the existing notes (e.g. a note
    # that explicitly says "15-round CRAFT differential distinguisher").
    # This avoids hand-editing a 100KB generated file while preserving the
    # original record and its provenance.
    overrides_path = KB_DIR / "benchmarks" / "overrides.yaml"
    if overrides_path.exists():
        doc = _load(overrides_path)
        allowed = {
            "distinguisher_rounds", "balanced_bits", "access_model",
            "time_log2", "data_log2", "memory_log2", "probability_log2",
            "verified", "notes",
        }
        for item in doc.get("overrides", []):
            match = item.get("match") or {}
            changes = item.get("set") or {}
            if not match or not changes:
                continue
            sets = {k: v for k, v in changes.items() if k in allowed}
            if not sets:
                continue
            where_parts: List[str] = []
            where_params: List[Any] = []
            for key, value in match.items():
                if value is None:
                    where_parts.append(f"{key} IS NULL")
                else:
                    where_parts.append(f"{key}=?")
                    where_params.append(value)
            where = " AND ".join(where_parts)
            assignments = ", ".join(f"{k}=?" for k in sets)
            conn.execute(
                f"UPDATE attacks SET {assignments} WHERE {where}",
                list(sets.values()) + where_params,
            )
    return count


def ingest_code_templates(conn: sqlite3.Connection) -> int:
    path = KB_DIR / "code" / "templates.yaml"
    if not path.exists():
        return 0
    doc = _load(path)
    count = 0
    for t in doc.get("templates", []):
        row = {
            "slug": t["slug"],
            "name": t["name"],
            "category": t.get("category"),
            "language": t.get("language"),
            "solver": t.get("solver"),
            "description": t.get("description"),
            "repo_url": t.get("repo_url"),
            "path": t.get("path"),
            "tags": jdump(t.get("tags", [])),
        }
        _upsert(conn, "code_templates", "slug", row)
        count += 1
    return count


def ingest_methods(conn: sqlite3.Connection) -> int:
    """Ingest executable method cards (teacher sub-library 1)."""
    count = 0
    for path in sorted((KB_DIR / "methods").glob("*.yaml")):
        doc = _load(path)
        for item in doc.get("methods", []):
            slug = str(item.get("slug") or "").strip()
            name = str(item.get("name_zh") or item.get("name_en") or slug).strip()
            if not slug or not name:
                continue
            row = {
                "slug": slug,
                "name": name,
                "name_zh": item.get("name_zh"),
                "name_en": item.get("name_en"),
                "category": item.get("teacher_category") or item.get("category"),
                "attack_type": item.get("attack_type"),
                "status": item.get("status", "reference-only"),
                "summary": item.get("idea"),
                "spec_json": jdump(item),
                "source": path.name,
            }
            _upsert(conn, "method_cards", "slug", row)
            count += 1
    return count


def ingest_tasks(conn: sqlite3.Connection) -> int:
    path = KB_DIR / "tasks.yaml"
    if not path.exists():
        return 0
    doc = _load(path)
    count = 0
    for t in doc.get("tasks", []):
        row = {
            "slug": t["slug"],
            "title": t["title"],
            "module": t.get("module"),
            "category": t.get("category"),
            "priority": t.get("priority", "P2"),
            "status": t.get("status", "todo"),
            "owner": t.get("owner"),
            "deliverable": t.get("deliverable"),
            "notes": t.get("notes"),
        }
        _upsert(conn, "tasks", "slug", row)
        count += 1
    return count


def ingest_skills(conn: sqlite3.Connection) -> int:
    """Ingest markdown skill packs under ``KB_DIR/skills/*/SKILL.md`` into SQLite."""
    from . import skills as skill_mod

    root = KB_DIR / "skills"
    if not root.exists():
        conn.execute("DELETE FROM skills")
        return 0
    seen: set[str] = set()
    count = 0
    for path in sorted(root.glob("*/SKILL.md")):
        try:
            item = skill_mod._load_path(path)
        except OSError:
            continue
        slug = str(item.get("name") or path.parent.name).strip()
        if not slug or slug in seen:
            continue
        seen.add(slug)
        row = {
            "slug": slug,
            "name": slug,
            "description": str(item.get("description") or ""),
            "roles_json": jdump(item.get("roles") or []),
            "tags_json": jdump(item.get("tags") or []),
            "is_paper": 1 if skill_mod.is_paper_skill(item) else 0,
            "path": str(path),
            "body": str(item.get("content") or ""),
        }
        _upsert(conn, "skills", "slug", row)
        count += 1
    for existing in query(conn, "SELECT slug FROM skills"):
        if str(existing["slug"]) not in seen:
            conn.execute("DELETE FROM skills WHERE slug=?", (existing["slug"],))
    return count


def prune_papers(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Delete DB papers no longer present in any literature YAML.

    Papers referenced by attacks are kept, because deleting them would leave
    dangling ``source_slug`` values.  Use this after deleting/renaming YAML
    entries, or after removing an auto-collected draft.
    """
    current: set[str] = set()
    for path in sorted((KB_DIR / "literature").glob("*.yaml")):
        try:
            for p in _load(path).get("papers", []):
                if p.get("slug"):
                    current.add(str(p["slug"]))
        except Exception:
            continue

    aliases = _load_aliases()
    current -= {
        alias for alias, canonical in aliases.items()
        if canonical in current
    }

    referenced = {
        str(r["source_slug"])
        for r in query(conn, "SELECT DISTINCT source_slug FROM attacks WHERE source_slug IS NOT NULL")
    }
    removed: List[str] = []
    skipped: List[str] = []
    for row in query(conn, "SELECT slug FROM papers"):
        slug = str(row["slug"])
        if slug in current:
            continue
        if slug in referenced:
            skipped.append(slug)
            continue
        conn.execute("DELETE FROM papers WHERE slug=?", (slug,))
        removed.append(slug)
    conn.commit()
    if removed:
        rebuild_search_index(conn)
    return {
        "removed": len(removed),
        "skipped_referenced": len(skipped),
        "removed_slugs": removed,
        "skipped_slugs": skipped,
    }


def prune_standards(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Delete standards that no longer exist in the YAML source."""
    path = KB_DIR / "standards" / "standards.yaml"
    current: set[str] = set()
    if path.exists():
        for standard in _load(path).get("standards", []):
            if standard.get("slug"):
                current.add(str(standard["slug"]))
    removed: List[str] = []
    for row in query(conn, "SELECT slug FROM standards"):
        slug = str(row["slug"])
        if slug not in current:
            conn.execute("DELETE FROM standards WHERE slug=?", (slug,))
            removed.append(slug)
    conn.commit()
    if removed:
        rebuild_search_index(conn)
    return {"removed": len(removed), "removed_slugs": removed}


def ingest_library_cards(conn: sqlite3.Connection) -> int:
    """Hydrate curated page-cited full-text library documents & approved cards from kb/library/*.yaml.

    Preserves any locally archived full-PDF records already present in SQLite (never overwrites
    local multi-page PDF archives with excerpt-only stubs).
    """
    lib_dir = KB_DIR / "library"
    if not lib_dir.exists():
        return 0
    from . import library as _lib

    _lib._ensure_tables(conn)
    count = 0
    for path in sorted(lib_dir.glob("*.yaml")):
        doc = _load(path)
        for item in doc.get("library_documents") or []:
            pid = str(item.get("paper_id") or "").strip()
            if not pid:
                continue
            existing = conn.execute("SELECT paper_id, text_pages FROM library_papers WHERE paper_id=?", (pid,)).fetchone()
            excerpts = item.get("excerpts") or []
            if not existing:
                fulltext_parts = [f"[p.{ex.get('page', 1)}]\n{ex.get('text', '')}" for ex in excerpts]
                conn.execute(
                    "INSERT OR IGNORE INTO library_papers "
                    "(paper_id, paper_slug, title, authors, year, venue, topic, filename, source_url, "
                    "sha256, bytes, total_pages, text_pages, complete, parser, fulltext) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        pid,
                        item.get("paper_slug"),
                        str(item.get("title") or pid),
                        item.get("authors"),
                        item.get("year"),
                        item.get("venue"),
                        item.get("topic"),
                        item.get("filename"),
                        item.get("source_url"),
                        str(item.get("sha256") or pid),
                        int(item.get("bytes") or 0),
                        int(item.get("total_pages") or max(1, len(excerpts))),
                        int(item.get("text_pages") or max(1, len(excerpts))),
                        1,
                        str(item.get("parser") or "curated-yaml"),
                        "\n\n".join(fulltext_parts),
                    ),
                )
                for ex in excerpts:
                    pno = int(ex.get("page") or 1)
                    conn.execute(
                        "INSERT OR IGNORE INTO library_pages (paper_id, page, text) VALUES (?,?,?)",
                        (pid, pno, str(ex.get("text") or "")),
                    )
            for card in item.get("cards") or []:
                ckey = str(card.get("card_key") or "").strip()
                if not ckey:
                    continue
                exists_card = conn.execute(
                    "SELECT id FROM library_cards WHERE card_key=? AND version=1", (ckey,)
                ).fetchone()
                if exists_card:
                    count += 1
                    continue
                import hashlib as _hl
                body = str(card.get("body") or "")
                digest = _hl.sha256(body.encode("utf-8")).hexdigest()[:16]
                conn.execute(
                    "INSERT INTO library_cards "
                    "(card_key, version, paper_id, paper_slug, title, body, pages, status, "
                    "created_by, reviewed_by, review_note, digest) "
                    "VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        ckey,
                        pid,
                        item.get("paper_slug"),
                        str(card.get("title") or ckey),
                        body,
                        str(card.get("pages") or "1"),
                        str(card.get("status") or "approved"),
                        "symagent-kb-library",
                        str(card.get("reviewed_by") or "forensic-verifier"),
                        str(card.get("review_note") or "Curated verbatim page-cited card."),
                        digest,
                    ),
                )
                count += 1
    return count


def ingest_all(conn: sqlite3.Connection) -> Dict[str, int]:
    with conn:
        stats = {
            "ciphers": ingest_ciphers(conn),
            "standards": ingest_standards(conn),
            "papers": ingest_literature(conn),
            "attacks": ingest_benchmarks(conn),
            "code_templates": ingest_code_templates(conn),
            "method_cards": ingest_methods(conn),
            "skills": ingest_skills(conn),
            "tasks": ingest_tasks(conn),
            "library_cards": ingest_library_cards(conn),
        }
        rebuild_search_index(conn)
        from . import kb_dispatch
        stats["action_index"] = kb_dispatch.rebuild_cipher_action_index(conn)
    return stats


def get_cipher(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
    if not row:
        return None
    from . import lifecycle as _lifecycle
    from .db import jload

    cipher = _lifecycle.enrich_cipher_row(dict(row))
    cipher["spec"] = jload(cipher.pop("spec_json"), {})
    cipher["variants"] = [dict(r) for r in query(conn, "SELECT * FROM cipher_variants WHERE cipher_slug=? ORDER BY key_bits", (slug,))]
    cipher["components"] = [
        dict(r)
        for r in query(conn, "SELECT * FROM components WHERE cipher_slug=? ORDER BY kind,name", (slug,))
    ]
    for c in cipher["components"]:
        c["spec"] = jload(c.pop("spec_json"), {})
        c["properties"] = jload(c.pop("properties_json"), {})
    cipher["test_vectors"] = [dict(r) for r in query(conn, "SELECT * FROM test_vectors WHERE cipher_slug=?", (slug,))]
    cipher["attacks"] = [
        dict(r)
        for r in query(
            conn,
            "SELECT a.*, p.title AS source_title, p.authors AS source_authors, "
            "p.venue AS source_venue, p.year AS source_year, p.url AS source_url FROM attacks a "
            "LEFT JOIN papers p ON p.slug=a.source_slug "
            "WHERE a.cipher_slug=? ORDER BY COALESCE(a.rounds_broken, a.distinguisher_rounds) DESC",
            (slug,),
        )
    ]
    return cipher


def list_ciphers(
    conn: sqlite3.Connection,
    *,
    lifecycle_status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    from . import lifecycle as _lifecycle

    rows = [_lifecycle.enrich_cipher_row(dict(r)) for r in query(conn, "SELECT * FROM ciphers ORDER BY family, name")]
    if lifecycle_status:
        want = str(lifecycle_status).strip().lower()
        rows = [r for r in rows if r.get("lifecycle_status") == want]
    return rows


def get_method(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM method_cards WHERE slug=?", (slug,))
    if not row:
        return None
    method = dict(row)
    method["spec"] = jload(method.pop("spec_json"), {})
    return method


def list_methods(conn: sqlite3.Connection, category: Optional[str] = None,
                 status: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM method_cards WHERE 1=1"
    params: List[Any] = []
    if category:
        sql += " AND category=?"
        params.append(category)
    if status:
        sql += " AND status=?"
        params.append(status)
    sql += " ORDER BY category, slug"
    out = []
    for row in query(conn, sql, params):
        item = dict(row)
        item["spec"] = jload(item.pop("spec_json"), {})
        out.append(item)
    return out


def list_standards(conn: sqlite3.Connection, organization: Optional[str] = None,
                   algorithm: Optional[str] = None) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM standards WHERE 1=1"
    params: List[Any] = []
    if organization:
        sql += " AND organization=?"
        params.append(organization)
    if algorithm:
        sql += " AND algorithms LIKE ?"
        params.append(f"%{algorithm}%")
    sql += " ORDER BY organization, year, standard_id"
    out = []
    for r in query(conn, sql, params):
        d = dict(r)
        d["algorithms"] = jload(d.get("algorithms"), [])
        out.append(d)
    return out


_STANDARD_ALIASES = {
    "3des": ["3DES", "TDEA", "TDES", "Triple-DES"],
    "sha256": ["SHA-256", "SHA-2"],
    "sha512": ["SHA-512", "SHA-2"],
    "sha3": ["SHA-3", "SHAKE", "Keccak"],
    "zuc": ["ZUC", "128-EEA3", "128-EIA3"],
    "grain-128aead": [],
    "grain-128": ["Grain"],
    "salsa20": ["Salsa20"],
    "chacha20": ["ChaCha20"],
    "ascon": ["Ascon"],
    "gift": ["GIFT"],
    "skinny": ["SKINNY"],
    "rectangle": ["RECTANGLE"],
    "alzette": ["Alzette"],
}


def standards_for_cipher(
    conn: sqlite3.Connection,
    slug: str,
    name: str,
    standards: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    terms = {slug.upper(), name.upper()}
    terms.update(x.upper() for x in _STANDARD_ALIASES.get(slug.lower(), []))
    all_stds = standards if standards is not None else list_standards(conn)
    out: List[Dict[str, Any]] = []
    for s in all_stds:
        algorithms = [str(a).upper() for a in (s.get("algorithms") or [])]
        if any(t and (t in a or a in t) for t in terms for a in algorithms):
            out.append(s)
    return out


def get_standard(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM standards WHERE slug=?", (slug,))
    if not row:
        return None
    d = dict(row)
    d["algorithms"] = jload(d.get("algorithms"), [])
    return d


def rebuild_search_index(conn: sqlite3.Connection) -> None:
    """Rebuild the unified FTS5 index from the structured tables."""
    from . import lifecycle as _lifecycle

    conn.execute("DELETE FROM search_docs")
    for r in query(conn, "SELECT * FROM ciphers"):
        lc = _lifecycle.enrich_cipher_row(dict(r))
        body = " ".join(
            str(x or "")
            for x in (
                r["description"],
                r["structure"],
                r["family"],
                r["standard"],
                r["spec_json"],
                lc["lifecycle_label"],
                lc["lifecycle_label_en"],
                lc["lifecycle_note"],
                lc["lifecycle_search_tokens"],
            )
        )
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("cipher", r["slug"], r["name"], body, f"{r['family']} {r['structure']} {lc['lifecycle_status']} {lc['lifecycle_label']}"),
        )
    for r in query(conn, "SELECT * FROM papers"):
        body = " ".join(
            str(x or "") for x in (r["authors"], r["venue"], r["abstract"], r["notes"], r["tags"])
        )
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("paper", r["slug"], r["title"], body, f"{r['category']} {r['subcategory']}"),
        )
    for r in query(conn, "SELECT * FROM standards"):
        body = " ".join(
            str(x or "") for x in (
                r["standard_id"], r["organization"], r["year"], r["status"],
                r["algorithms"], r["scope"], r["notes"],
            )
        )
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("standard", r["slug"], r["title"], body, f"{r['organization']} {r['standard_id']} {r['status']}"),
        )
    for r in query(conn, "SELECT * FROM attacks"):
        title = f"{r['cipher_slug']} {r['variant'] or ''} {r['attack_type']} {r['model'] or ''}".strip()
        body = " ".join(
            str(x or "")
            for x in (
                r["notes"], r["source_slug"], r["year"], r["rounds_broken"],
                r["distinguisher_rounds"], r["time_log2"], r["data_log2"],
            )
        )
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("attack", f"{r['id']}", title, body, f"{r['cipher_slug']} {r['attack_type']} {r['model']}"),
        )
    for r in query(conn, "SELECT * FROM code_templates"):
        body = " ".join(str(x or "") for x in (r["description"], r["repo_url"], r["tags"], r["solver"]))
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("template", r["slug"], r["name"], body, f"{r['category']} {r['language']}"),
        )
    for r in query(conn, "SELECT * FROM tasks"):
        body = " ".join(str(x or "") for x in (r["deliverable"], r["notes"], r["module"], r["category"]))
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("task", r["slug"], r["title"], body, f"{r['module']} {r['status']} {r['priority']}"),
        )
    for r in query(conn, "SELECT * FROM method_cards"):
        body = " ".join(
            str(x or "") for x in (r["summary"], r["spec_json"], r["name_en"], r["attack_type"])
        )
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("method", r["slug"], r["name"], body, f"{r['category']} {r['status']} {r['attack_type']}"),
        )
    for r in query(conn, "SELECT * FROM skills"):
        tags_list = jload(r["tags_json"], [])
        roles_list = jload(r["roles_json"], [])
        body = " ".join(
            str(x or "") for x in (r["description"], (r["body"] or "")[:3000])
        )
        tag_str = " ".join(str(x) for x in (list(tags_list) + list(roles_list)))
        conn.execute(
            "INSERT INTO search_docs (kind,slug,title,body,tags) VALUES (?,?,?,?,?)",
            ("skill", r["slug"], r["name"], body, tag_str),
        )
    # Merge FTS5 segments after a full rebuild so query latency stays stable
    # as the KB grows.  This is a no-op on a fresh/empty index.
    try:
        conn.execute("INSERT INTO search_docs(search_docs) VALUES('optimize')")
    except sqlite3.OperationalError:
        pass
    conn.commit()


_KIND_MAP = {
    "cipher": "ciphers",
    "standard": "standards",
    "paper": "papers",
    "attack": "attacks",
    "template": "templates",
    "task": "tasks",
    "method": "methods",
    "skill": "skills",
}


def _fts_query(text: str, mode: str = "and") -> str:
    tokens = re.findall(r"[0-9A-Za-z_\u4e00-\u9fff]+", text)
    if not tokens:
        return ""
    joiner = " OR " if mode == "or" else " AND "
    return joiner.join(f'"{t}"' for t in tokens)


def _search_fts(conn: sqlite3.Connection, text: str, limit: int,
                kind: Optional[str] = None, mode: str = "and") -> Dict[str, List[Dict[str, Any]]]:
    """One FTS query, then group by kind in Python.

    The old implementation issued one query per kind (7+ per expansion).  A
    single query with a bounded candidate set is both faster and fairer when
    one category has many matches.
    """
    out: Dict[str, List[Dict[str, Any]]] = {v: [] for v in _KIND_MAP.values()}
    match = _fts_query(text, mode=mode)
    if not match:
        return out
    base_sql = (
        "SELECT kind, slug, title, "
        "snippet(search_docs, 3, '<mark>', '</mark>', '…', 24) AS snippet, "
        "bm25(search_docs, 0.0, 0.0, 10.0, 1.0, 3.0) AS rank, "
        "CASE WHEN lower(title)=lower(?) THEN 0 ELSE 1 END AS exact_miss "
        "FROM search_docs WHERE search_docs MATCH ?"
    )
    params: List[Any] = [text, match]
    if kind:
        base_sql += " AND kind=?"
        params.append(kind)
        fetch = max(limit, 1)
    else:
        # Fetch enough rows to give every kind a chance without doing seven
        # separate queries.  The app-level cap below restores per-kind limits.
        fetch = max(limit * max(1, len(_KIND_MAP)) * 3, limit)
    base_sql += " ORDER BY exact_miss, rank LIMIT ?"
    params.append(fetch)
    try:
        rows = query(conn, base_sql, params)
    except sqlite3.OperationalError:
        return out
    for row in rows:
        key = _KIND_MAP.get(str(row["kind"]))
        if not key:
            continue
        if len(out[key]) < limit:
            out[key].append(dict(row))
    return out


def _like_terms(text: str) -> List[str]:
    """Split a query into LIKE terms; long CJK runs become 2-char chunks."""
    terms: List[str] = []
    for token in re.split(r"\s+", text.strip()):
        if not token:
            continue
        if len(token) >= 4 and all("\u4e00" <= ch <= "\u9fff" for ch in token):
            terms.extend(token[i : i + 2] for i in range(0, len(token) - 1, 2))
        else:
            terms.append(token)
    return terms or [text]


def _search_like(conn: sqlite3.Connection, text: str, limit: int,
                 kind: Optional[str] = None) -> Dict[str, List[Dict[str, Any]]]:
    """Fast substring fallback over the unified FTS table.

    Trigram FTS needs at least three characters, so 1–2 character Chinese
    queries (e.g. “差分”) still need a substring scan.  Scanning the 700-ish
    rows of ``search_docs`` once is much cheaper than scanning seven base
    tables separately, and it keeps results in the same shape as FTS hits.
    """
    terms = _like_terms(text)
    like_terms = [f"%{t}%" for t in terms]
    where = " AND ".join("(title LIKE ? OR body LIKE ? OR tags LIKE ?)" for _ in terms)
    params: List[Any] = []
    for lt in like_terms:
        params.extend([lt, lt, lt])
    sql = "SELECT kind, slug, title, body FROM search_docs WHERE " + where
    if kind:
        sql += " AND kind=?"
        params.append(kind)
    sql += " LIMIT ?"
    params.append(max(limit * max(1, len(_KIND_MAP)), limit))
    out: Dict[str, List[Dict[str, Any]]] = {v: [] for v in _KIND_MAP.values()}
    for row in query(conn, sql, params):
        key = _KIND_MAP.get(str(row["kind"]))
        if not key or len(out[key]) >= limit:
            continue
        out[key].append({
            "kind": row["kind"],
            "slug": row["slug"],
            "title": row["title"],
            "snippet": str(row["body"] or "")[:180],
            "rank": None,
        })
    return out


@lru_cache(maxsize=8)
def _load_terms_cached(kb_dir: str) -> tuple:
    path = Path(kb_dir) / "terms.yaml"
    if not path.exists():
        return ()
    try:
        doc = _load(path)
    except Exception:
        return ()
    return tuple(item for item in doc.get("terms", []) if isinstance(item, dict))


def _title_anchor(conn: sqlite3.Connection, text: str, limit: int = 2) -> Dict[str, List[Dict[str, Any]]]:
    """Prepend exact/prefix title matches for algorithm names.

    FTS AND semantics can drop the target algorithm when the query also
    contains a method word (``SM4 线性`` -> ``SM4 linear``), because the
    cipher's own profile may use the Chinese word ``线性``.  A tiny title
    prefix probe restores the obvious hit without a full second search.
    """
    tokens = re.findall(r"[0-9A-Za-z_\u4e00-\u9fff]+", text)
    out: Dict[str, List[Dict[str, Any]]] = {v: [] for v in _KIND_MAP.values()}
    seen: set = set()
    for token in tokens[:4]:
        if len(token) < 2:
            continue
        rows = query(
            conn,
            "SELECT kind,slug,title,snippet(search_docs,3,'<mark>','</mark>','…',20) AS snippet "
            "FROM search_docs WHERE lower(title) LIKE lower(?) "
            "ORDER BY LENGTH(title) LIMIT ?",
            (f"{token}%", max(limit, 1)),
        )
        for row in rows:
            key = _KIND_MAP.get(str(row["kind"]))
            if not key:
                continue
            slug = row["slug"]
            if (key, slug) in seen or len(out[key]) >= limit:
                continue
            seen.add((key, slug))
            item = dict(row)
            item["rank"] = None
            out[key].append(item)
    return out


def _load_terms() -> List[Dict[str, Any]]:
    # Cache by KB_DIR so tests that monkeypatch KB_DIR do not see stale terms.
    return [dict(item) for item in _load_terms_cached(str(KB_DIR))]


def _canonicalize_query(text: str) -> str:
    """Replace known Chinese/alias terms in-place with their canonical token.

    Example: ``SM4 线性`` -> ``SM4 linear``; ``PRESENT 差分 聚类`` ->
    ``PRESENT differential clustering``.  This keeps the algorithm/endpoint
    constraint in the same query instead of degrading to a bare
    ``linear`` search.
    """
    out = text
    replacements: List[tuple[str, str]] = []
    lower = text.lower()
    for item in _load_terms():
        canonical = str(item.get("canonical") or "").strip()
        if not canonical:
            continue
        aliases = [str(item.get("zh") or "")]
        aliases.extend(str(a) for a in (item.get("aliases") or []))
        for alias in aliases:
            alias = alias.strip()
            if not alias or alias.lower() not in lower or alias.lower() == canonical.lower():
                continue
            # Only canonicalize CJK aliases in-place.  Replacing English
            # aliases such as "linear hull" -> "clustering" would destroy the
            # user's intended method.
            if not any("\u4e00" <= ch <= "\u9fff" for ch in alias):
                continue
            replacements.append((alias, canonical))
    for alias, canonical in sorted(replacements, key=lambda pair: -len(pair[0])):
        out = re.sub(re.escape(alias), canonical, out, flags=re.IGNORECASE)
    return out


def _query_variants(text: str) -> List[str]:
    """Expand a Chinese/method query with canonical English terms (and vice versa).

    This is intentionally lexical, not semantic: it fixes the common case where
    the UI query is Chinese but the paper title/abstract is English.  It does
    not claim to replace embeddings or a proper thesaurus.
    """
    canonical_text = _canonicalize_query(text)
    variants = [canonical_text, text]
    lower = text.lower()
    for item in _load_terms():
        canonical = str(item.get("canonical") or "").strip()
        if not canonical:
            continue
        aliases = [canonical, str(item.get("zh") or "")]
        aliases.extend(str(a) for a in (item.get("aliases") or []))
        matched = any(alias and alias.lower() in lower for alias in aliases)
        if not matched:
            continue
        # Do not add a broad English token when it is already in the query
        # (e.g. "PRESENT linear" should not degrade to a bare "linear" search).
        if canonical.lower() in lower:
            continue
        variants.append(canonical)
    # Stable de-duplication.
    seen: set = set()
    out: List[str] = []
    for item in variants:
        key = item.lower().strip()
        if key and key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _merge_search_results(target: Dict[str, List[Dict[str, Any]]],
                          extra: Dict[str, List[Dict[str, Any]]],
                          limit: int) -> None:
    for key, rows in extra.items():
        target.setdefault(key, [])
        seen = {r.get("slug") for r in target[key]}
        for row in rows:
            slug = row.get("slug")
            if slug in seen:
                continue
            seen.add(slug)
            target[key].append(row)
            if len(target[key]) >= limit:
                break


def search(conn: sqlite3.Connection, text: str, limit: int = 20, kind: Optional[str] = None) -> Dict[str, List[Dict[str, Any]]]:
    """Search the unified index with bilingual/method alias expansion.

    Strategy (cheap to expensive):
    1. strict AND query on the canonicalized + original variants;
    2. relaxed OR query only when the strict pass found little/nothing;
    3. substring fallback for 1–2 character queries or zero results.
    """
    text = text.strip()
    if not text:
        return {v: [] for v in _KIND_MAP.values()}
    variants = _query_variants(text)
    out: Dict[str, List[Dict[str, Any]]] = {v: [] for v in _KIND_MAP.values()}
    for query_text in variants:
        _merge_search_results(out, _search_fts(conn, query_text, limit, kind=kind), limit)
    total = sum(len(v) for v in out.values())
    if total == 0:
        for query_text in variants:
            _merge_search_results(
                out, _search_fts(conn, query_text, limit, kind=kind, mode="or"), limit
            )
        total = sum(len(v) for v in out.values())
    anchors = _title_anchor(conn, text, limit=2)
    for key, rows in anchors.items():
        if kind and key != _KIND_MAP.get(kind):
            continue
        existing = {row.get("slug") for row in out.get(key, [])}
        # Only fill a category that FTS missed, or force the obvious cipher
        # hit to the front.  Do not reorder categories that already matched.
        if out.get(key) and key != "ciphers":
            continue
        prepend = [row for row in rows if row.get("slug") not in existing]
        if prepend:
            out[key] = (prepend + out.get(key, []))[:limit]
    if total == 0 or len(text.replace(" ", "")) < 3:
        for query_text in variants:
            like_out = _search_like(conn, query_text, limit, kind=kind)
            _merge_search_results(out, like_out, limit)
    return {key: rows[:limit] for key, rows in out.items()}


def validate(conn: sqlite3.Connection) -> List[Dict[str, str]]:
    """Return data-quality warnings for the knowledge base."""
    warnings: List[Dict[str, str]] = []
    for r in query(
        conn,
        "SELECT a.id,a.cipher_slug,a.variant,a.attack_type,a.source_slug FROM attacks a "
        "LEFT JOIN papers p ON p.slug=a.source_slug "
        "WHERE a.source_slug IS NOT NULL AND p.slug IS NULL",
    ):
        warnings.append({"level": "error", "area": "attacks", "message": f"missing source paper: attack {r['id']} ({r['cipher_slug']}/{r['variant']}) -> {r['source_slug']}"})
    for r in query(
        conn,
        "SELECT id,cipher_slug,variant,attack_type FROM attacks "
        "WHERE rounds_broken IS NULL AND distinguisher_rounds IS NULL",
    ):
        warnings.append({"level": "warn", "area": "attacks", "message": f"no rounds recorded: attack {r['id']} ({r['cipher_slug']}/{r['variant']}/{r['attack_type']})"})
    for r in query(
        conn,
        "SELECT cipher_slug,variant,attack_type,COALESCE(rounds_broken,-1) rb,"
        "COALESCE(distinguisher_rounds,-1) dr,COALESCE(source_slug,'') src,COUNT(*) n "
        "FROM attacks GROUP BY cipher_slug,variant,attack_type,rb,dr,src HAVING n>1",
    ):
        warnings.append({"level": "warn", "area": "attacks", "message": f"possible duplicate: {r['cipher_slug']}/{r['variant']}/{r['attack_type']} ({r['n']} records)"})
    for r in query(conn, "SELECT slug FROM ciphers WHERE slug NOT IN (SELECT DISTINCT cipher_slug FROM cipher_variants)"):
        warnings.append({"level": "warn", "area": "ciphers", "message": f"cipher without variants: {r['slug']}"})
    for r in query(conn, "SELECT slug FROM ciphers WHERE slug NOT IN (SELECT DISTINCT cipher_slug FROM test_vectors)"):
        warnings.append({"level": "warn", "area": "ciphers", "message": f"cipher without test vectors: {r['slug']}"})
    for r in query(conn, "SELECT slug,title FROM papers WHERE year IS NULL OR year=0"):
        warnings.append({"level": "warn", "area": "papers", "message": f"paper missing year: {r['slug']} {r['title']}"})
    for r in query(conn, "SELECT id,cipher_slug,variant,attack_type FROM attacks WHERE verified=1 AND source_slug IS NULL"):
        warnings.append({"level": "warn", "area": "attacks", "message": f"verified without source: attack {r['id']} ({r['cipher_slug']}/{r['variant']}/{r['attack_type']})"})
    for r in query(conn, "SELECT slug,standard_id,title FROM standards WHERE url IS NULL"):
        warnings.append({"level": "warn", "area": "standards", "message": f"standard missing URL: {r['standard_id'] or r['slug']} ({r['title'][:60]})"})
    for r in query(conn, "SELECT slug,standard_id FROM standards WHERE verified=0"):
        warnings.append({"level": "warn", "area": "standards", "message": f"standard not verified: {r['standard_id'] or r['slug']}"})
    return warnings


def stats(conn: sqlite3.Connection) -> Dict[str, int]:
    tables = ["ciphers", "standards", "papers", "attacks", "code_templates", "method_cards", "skills", "experiments", "runs", "tasks", "test_vectors"]
    out: Dict[str, int] = {}
    for t in tables:
        row = conn.execute(f"SELECT COUNT(*) AS n FROM {t}").fetchone()
        out[t] = int(row["n"]) if row else 0
    out["verified_ciphers"] = int(
        conn.execute("SELECT COUNT(*) AS n FROM ciphers WHERE verified=1").fetchone()["n"]
    )
    out["verified_vectors"] = int(
        conn.execute("SELECT COUNT(*) AS n FROM test_vectors WHERE verified=1").fetchone()["n"]
    )
    return out


def ensure_kb_initialized(conn: sqlite3.Connection, *, verbose: bool = False) -> bool:
    """Zero-friction auto-bootstrap: if the SQLite KB has 0 ciphers, run ``ingest_all`` once.

    Returns ``True`` if auto-ingestion ran, ``False`` if the DB was already populated.
    """
    try:
        row = conn.execute("SELECT COUNT(*) AS n FROM ciphers").fetchone()
        if row and int(row["n"]) > 0:
            return False
    except Exception:
        return False
    if verbose:
        print("[SymAgent] 检测到首次运行（空知识库），正在自动初始化 356 算法 / 1,050 文献 / 691 攻击基准…", flush=True)
    ingest_all(conn)
    return True
