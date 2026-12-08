from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

from .config import KB_DIR
from .db import jdump, query, query_one


def _load(path: Path) -> Dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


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
    count = 0
    for path in sorted((KB_DIR / "ciphers").glob("*.yaml")):
        doc = _load(path)
        cipher = doc.get("cipher")
        if not cipher:
            continue
        slug = cipher["slug"]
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
                "(cipher_slug,variant,key_hex,plaintext_hex,ciphertext_hex,iv_hex,source,verified,notes) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    slug,
                    tv.get("variant"),
                    tv.get("key_hex"),
                    tv.get("plaintext_hex"),
                    tv.get("ciphertext_hex"),
                    tv.get("iv_hex"),
                    tv.get("source"),
                    1 if tv.get("verified", False) else 0,
                    tv.get("notes"),
                ),
            )
        count += 1
    return count


def ingest_literature(conn: sqlite3.Connection) -> int:
    count = 0
    for path in sorted((KB_DIR / "literature").glob("*.yaml")):
        doc = _load(path)
        for p in doc.get("papers", []):
            row = {
                "slug": p["slug"],
                "title": p["title"],
                "authors": p.get("authors"),
                "year": p.get("year"),
                "venue": p.get("venue"),
                "category": p.get("category"),
                "subcategory": p.get("subcategory"),
                "abstract": p.get("abstract"),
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
    count = 0
    for path in sorted((KB_DIR / "benchmarks").glob("*.yaml")):
        doc = _load(path)
        for a in doc.get("attacks", []):
            conn.execute(
                "INSERT INTO attacks "
                "(cipher_slug,variant,attack_type,model,distinguisher_rounds,rounds_broken,"
                "total_rounds,time_log2,data_log2,memory_log2,probability_log2,source_slug,"
                "year,verified,notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    a.get("cipher_slug"),
                    a.get("variant"),
                    a.get("attack_type"),
                    a.get("model"),
                    a.get("distinguisher_rounds"),
                    a.get("rounds_broken"),
                    a.get("total_rounds"),
                    a.get("time_log2"),
                    a.get("data_log2"),
                    a.get("memory_log2"),
                    a.get("probability_log2"),
                    a.get("source_slug"),
                    a.get("year"),
                    1 if a.get("verified", False) else 0,
                    a.get("notes"),
                ),
            )
            count += 1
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


def ingest_all(conn: sqlite3.Connection) -> Dict[str, int]:
    with conn:
        stats = {
            "ciphers": ingest_ciphers(conn),
            "papers": ingest_literature(conn),
            "attacks": ingest_benchmarks(conn),
            "code_templates": ingest_code_templates(conn),
            "tasks": ingest_tasks(conn),
        }
    return stats


def get_cipher(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
    if not row:
        return None
    from .db import jload

    cipher = dict(row)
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
            "SELECT a.*, p.title AS source_title, p.url AS source_url FROM attacks a "
            "LEFT JOIN papers p ON p.slug=a.source_slug "
            "WHERE a.cipher_slug=? ORDER BY COALESCE(a.rounds_broken, a.distinguisher_rounds) DESC",
            (slug,),
        )
    ]
    return cipher


def list_ciphers(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    return [dict(r) for r in query(conn, "SELECT * FROM ciphers ORDER BY family, name")]


def search(conn: sqlite3.Connection, text: str, limit: int = 20) -> Dict[str, List[Dict[str, Any]]]:
    like = f"%{text}%"
    out: Dict[str, List[Dict[str, Any]]] = {}
    out["ciphers"] = [
        dict(r)
        for r in query(
            conn,
            "SELECT slug,name,family,structure,block_bits,key_bits,rounds FROM ciphers "
            "WHERE name LIKE ? OR slug LIKE ? OR description LIKE ? LIMIT ?",
            (like, like, like, limit),
        )
    ]
    out["papers"] = [
        dict(r)
        for r in query(
            conn,
            "SELECT slug,title,authors,year,venue,category,subcategory FROM papers "
            "WHERE title LIKE ? OR authors LIKE ? OR tags LIKE ? OR category LIKE ? LIMIT ?",
            (like, like, like, like, limit),
        )
    ]
    out["attacks"] = [
        dict(r)
        for r in query(
            conn,
            "SELECT id,cipher_slug,attack_type,rounds_broken,total_rounds,time_log2,source_slug "
            "FROM attacks WHERE cipher_slug LIKE ? OR attack_type LIKE ? LIMIT ?",
            (like, like, limit),
        )
    ]
    out["templates"] = [
        dict(r)
        for r in query(
            conn,
            "SELECT slug,name,category,language,solver,repo_url FROM code_templates "
            "WHERE name LIKE ? OR description LIKE ? OR tags LIKE ? LIMIT ?",
            (like, like, like, limit),
        )
    ]
    return out


def stats(conn: sqlite3.Connection) -> Dict[str, int]:
    tables = ["ciphers", "papers", "attacks", "code_templates", "experiments", "runs", "tasks", "test_vectors"]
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
