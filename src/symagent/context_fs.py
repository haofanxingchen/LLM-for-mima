"""OpenViking-inspired virtual context filesystem over the SymAgent KB.

Everything is addressable under deterministic URIs:

    symagent://resources/ciphers/<slug>
    symagent://resources/methods/<slug>
    symagent://resources/papers/<slug>
    symagent://resources/standards/<slug>
    symagent://resources/pdf/<doc_id>
    symagent://resources/cards/<card_key>
    symagent://resources/experiments/<id>
    symagent://memories/research/<id>
    symagent://skills/<name>

Each entry supports progressive L0 (abstract, <=256 chars), L1 (overview,
<=4000 chars), L2 (detail) loading.  Directory entries get deterministic L0/L1
sidecars derived from their children.  `find` performs directory-aware
retrieval and records a retrieval trace.
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import kb, library, skills
from .db import jdump, jload, query, query_one, utcnow

SCHEME = "symagent://"


def parse_uri(uri: str) -> List[str]:
    raw = str(uri or "").strip()
    if raw.startswith(SCHEME):
        raw = raw[len(SCHEME):]
    raw = raw.strip("/")
    parts = [p for p in raw.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ValueError("invalid context URI")
    return parts


def make_uri(*parts: str) -> str:
    return SCHEME + "/".join(str(p).strip("/") for p in parts if str(p).strip("/"))


def _clip(text: Any, limit: int) -> str:
    s = str(text or "").strip().replace("\r", "")
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 1)].rstrip() + "…"


def _safe_json(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


# ---------------------------------------------------------------------------
# Resource adapters: each returns (l0, l1, l2, metadata) for a concrete URI
# ---------------------------------------------------------------------------

def _cipher_entry(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    record = kb.get_cipher(conn, slug)
    if not record:
        return None
    c = record.get("cipher") or record
    l0 = f"{c.get('name') or slug}: {c.get('family') or '-'} / {c.get('structure') or '-'}; " \
         f"{c.get('block_bits') or '?'}-bit block, {c.get('key_bits') or '?'}-bit key, {c.get('rounds') or '?'} rounds."
    l1_lines = [l0, "", "Variants: " + ", ".join(
        f"{v.get('name')} ({v.get('block_bits')}/{v.get('key_bits')}/{v.get('rounds')}r)"
        for v in (record.get("variants") or [])[:12]
    )]
    if record.get("description"):
        l1_lines.append("")
        l1_lines.append(str(record["description"]))
    return {
        "uri": make_uri("resources", "ciphers", c.get("slug") or slug),
        "context_type": "resource", "kind": "cipher", "id": c.get("slug") or slug,
        "title": c.get("name") or slug,
        "l0": _clip(l0, 256), "l1": _clip("\n".join(l1_lines), 4000),
        "l2": json.dumps(record, ensure_ascii=False, indent=2),
        "tags": [str(c.get("family") or ""), str(c.get("structure") or "")],
        "updated_at": c.get("created_at"),
    }


def _method_entry(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    record = kb.get_method(conn, slug)
    if not record:
        return None
    m = record.get("method") or record
    desc = m.get("summary") or m.get("idea") or ""
    l0 = f"{m.get('name') or slug}: {m.get('name_en') or ''} [{m.get('teacher_category') or m.get('category') or '-'}] " \
         f"status={m.get('status') or '-'}"
    l1 = "\n".join([
        _clip(desc, 1200),
        f"attack_type: {m.get('attack_type')}",
        f"status: {m.get('status')}",
    ])
    return {
        "uri": make_uri("resources", "methods", m.get("slug") or slug),
        "context_type": "resource", "kind": "method", "id": m.get("slug") or slug,
        "title": m.get("name") or slug,
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": json.dumps(record, ensure_ascii=False, indent=2),
        "tags": ["method", str(m.get("attack_type") or "")],
        "updated_at": m.get("created_at"),
    }


def _paper_entry(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM papers WHERE slug=?", (slug,))
    if not row:
        return None
    p = dict(row)
    l0 = f"{p.get('title')} ({p.get('year') or '?'}, {p.get('venue') or '-'}) — {p.get('authors') or ''}"
    l1 = "\n".join([l0, "", _clip(p.get("abstract") or "", 2500), f"url: {p.get('url') or ''}"])
    return {
        "uri": make_uri("resources", "papers", slug),
        "context_type": "resource", "kind": "paper", "id": slug,
        "title": p.get("title") or slug,
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": json.dumps(p, ensure_ascii=False, indent=2),
        "tags": [str(p.get("category") or ""), str(p.get("subcategory") or "")],
        "updated_at": p.get("created_at"),
    }


def _standard_entry(conn: sqlite3.Connection, slug: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM standards WHERE slug=?", (slug,))
    if not row:
        return None
    s = dict(row)
    l0 = f"{s.get('standard_id') or s.get('title')} — {s.get('organization') or ''} ({s.get('year') or '?'})"
    l1 = "\n".join([l0, str(s.get("title") or ""), str(s.get("scope") or "")[:2000]])
    return {
        "uri": make_uri("resources", "standards", slug),
        "context_type": "resource", "kind": "standard", "id": slug,
        "title": s.get("title") or slug,
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": json.dumps(s, ensure_ascii=False, indent=2),
        "tags": [str(s.get("organization") or "")],
        "updated_at": s.get("created_at"),
    }


def _pdf_entry(conn: sqlite3.Connection, doc_id: str) -> Optional[Dict[str, Any]]:
    doc = library.get_document(conn, doc_id)
    if not doc:
        return None
    first = query_one(conn, "SELECT text FROM pdf_pages WHERE doc_id=? AND page_no=1", (int(doc["id"]),))
    pages = query(conn, "SELECT page_no,text FROM pdf_pages WHERE doc_id=? ORDER BY page_no", (int(doc["id"]),))
    l0 = f"{doc.get('title')} — {doc.get('authors') or ''} ({doc.get('topic') or ''}); {doc.get('page_count')} pages/sections"
    l1_parts = [l0, ""]
    for row in pages[:6]:
        excerpt = _clip(row["text"], 500)
        l1_parts.append(f"- section {row['page_no']}: {excerpt}")
    return {
        "uri": make_uri("resources", "pdf", str(doc["id"])),
        "context_type": "resource", "kind": "pdf_document", "id": str(doc["id"]),
        "title": doc.get("title") or str(doc_id),
        "l0": _clip(l0, 256), "l1": _clip("\n".join(l1_parts), 4000),
        "l2": (first["text"] if first else ""),
        "tags": [str(doc.get("topic") or ""), "pdf"],
        "updated_at": doc.get("created_at"),
        "pages": len(pages),
    }


def _card_entry(conn: sqlite3.Connection, card_key: str) -> Optional[Dict[str, Any]]:
    card = library.get_card(conn, card_key)
    if not card:
        return None
    l0 = f"[{card.get('kind') or 'general'}] {card.get('title')} — status={card.get('status')} v{card.get('version')}"
    deps = card.get("depends_on") or []
    l1 = "\n".join([
        l0,
        f"topic: {card.get('topic') or '-'} | pages: {card.get('pages')} | depends_on: {deps}",
        "",
        _clip(card.get("body") or "", 3000),
    ])
    return {
        "uri": make_uri("resources", "cards", card_key),
        "context_type": "resource", "kind": "knowledge_card", "id": card_key,
        "title": card.get("title") or card_key,
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": json.dumps(card, ensure_ascii=False, indent=2),
        "tags": [str(card.get("kind") or ""), str(card.get("topic") or ""), str(card.get("status") or "")],
        "updated_at": card.get("updated_at"),
    }


def _experiment_entry(conn: sqlite3.Connection, exp_id: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM experiments WHERE id=?", (int(exp_id),)) if str(exp_id).isdigit() else None
    if not row:
        return None
    e = dict(row)
    best = jload(e.get("best_result_json"), {}) or {}
    l0 = f"#{e['id']} {e.get('slug')} — {e.get('cipher_slug')}/{e.get('method')} status={e.get('status')} " \
         f"best_rounds={best.get('rounds')}"
    l1 = "\n".join([
        l0,
        f"objective={e.get('objective')} boundary={best.get('model_boundary') or '-'}",
        f"probability_log2={best.get('probability_log2')} report={e.get('report_path')}",
    ])
    return {
        "uri": make_uri("resources", "experiments", str(e["id"])),
        "context_type": "resource", "kind": "experiment", "id": str(e["id"]),
        "title": f"Experiment #{e['id']} {e.get('slug')}",
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": json.dumps(e, ensure_ascii=False, indent=2),
        "tags": [str(e.get("method") or ""), str(e.get("cipher_slug") or "")],
        "updated_at": e.get("finished_at") or e.get("started_at"),
    }


def _memory_entry(conn: sqlite3.Connection, mem_id: str) -> Optional[Dict[str, Any]]:
    row = query_one(conn, "SELECT * FROM research_memory WHERE id=?", (int(mem_id),)) if str(mem_id).isdigit() else None
    if not row:
        return None
    m = dict(row)
    l0 = f"[{m.get('kind')}] {m.get('title')} ({m.get('cipher_slug') or '-'}/{m.get('method') or '-'})"
    l1 = "\n".join([l0, f"status={m.get('status')} confidence={m.get('confidence')}", "", _clip(m.get("body"), 3000)])
    return {
        "uri": make_uri("memories", "research", str(m["id"])),
        "context_type": "memory", "kind": "research_memory", "id": str(m["id"]),
        "title": m.get("title") or f"memory {m_id}",
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": json.dumps(m, ensure_ascii=False, indent=2),
        "tags": [str(m.get("kind") or ""), str(m.get("status") or "")],
        "updated_at": m.get("updated_at"),
    }


def _skill_entry(name: str) -> Optional[Dict[str, Any]]:
    skill = skills.get_skill(name)
    if not skill:
        return None
    l0 = f"{skill.get('description')} (roles={','.join(skill.get('roles') or []) or 'any'})"
    l1 = "\n".join([
        l0,
        f"allowed-tools: {', '.join(skill.get('allowed_tools') or []) or 'unspecified'}",
        f"revision: {skill.get('revision')}",
        "",
        skill.get("overview") or "",
    ])
    return {
        "uri": make_uri("skills", name),
        "context_type": "skill", "kind": "skill", "id": name,
        "title": name,
        "l0": _clip(l0, 256), "l1": _clip(l1, 4000),
        "l2": skill.get("raw") or skill.get("content") or "",
        "tags": skill.get("tags") or [],
        "updated_at": None,
    }


# ---------------------------------------------------------------------------
# Directory listing / tree / read
# ---------------------------------------------------------------------------

_ROOTS: Dict[Tuple[str, ...], Tuple[str, str]] = {
    (): ("SymAgent context filesystem", "Unified resources, memories and skills for the cryptanalysis agent."),
    ("resources",): ("Knowledge base resources", "Ciphers, methods, papers, standards, PDFs, cards, experiments."),
    ("resources", "ciphers"): ("Cipher records", "43 symmetric cipher references, parameters, components and vectors."),
    ("resources", "methods"): ("Method cards", "Executable cryptanalysis methodology cards A–K."),
    ("resources", "papers"): ("Literature index", "Curated papers, attack sources and benchmarks."),
    ("resources", "standards"): ("Standards", "FIPS/GB/ISO/RFC/eSTREAM/design specifications."),
    ("resources", "pdf"): ("PDF/Full-text documents", "Ingested PDF/Markdown/text/HTML/code documents and sections."),
    ("resources", "cards"): ("Knowledge cards", "Approved/pending/revoked K1/K2/K3 cards."),
    ("resources", "experiments"): ("Experiments", "Recorded solver experiments, results and boundaries."),
    ("memories",): ("Long-term research memory", "Lessons, results and decisions distilled from experiments/sessions."),
    ("memories", "research"): ("Research memory entries", "Searchable lessons, results and decisions."),
    ("skills",): ("Agent procedural skills", "Role-scoped SKILL.md playbooks."),
}


def _child_entries(conn: sqlite3.Connection, parts: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if parts == []:
        for name in ("resources", "memories", "skills"):
            l0, l1 = _ROOTS[(name,)]
            out.append({"uri": make_uri(name), "type": "dir", "name": name,
                        "l0": l0, "l1": l1})
        return out
    if parts == ["resources"]:
        for name in ("ciphers", "methods", "papers", "standards", "pdf", "cards", "experiments"):
            l0, l1 = _ROOTS[("resources", name)]
            out.append({"uri": make_uri("resources", name), "type": "dir", "name": name,
                        "l0": l0, "l1": l1})
        return out
    if parts == ["memories"]:
        l0, l1 = _ROOTS[("memories", "research")]
        out.append({"uri": make_uri("memories", "research"), "type": "dir",
                    "name": "research", "l0": l0, "l1": l1})
        return out
    if parts == ["resources", "ciphers"]:
        for row in query(conn, "SELECT slug,name,family,structure FROM ciphers ORDER BY slug"):
            out.append({"uri": make_uri("resources", "ciphers", row["slug"]), "type": "file",
                        "name": row["slug"],
                        "l0": _clip(f"{row['name']} [{row['family']}/{row['structure']}]", 256)})
        return out
    if parts == ["resources", "methods"]:
        for row in query(conn, "SELECT slug,name,category,status FROM method_cards ORDER BY slug"):
            out.append({"uri": make_uri("resources", "methods", row["slug"]), "type": "file",
                        "name": row["slug"],
                        "l0": _clip(f"{row['name']} [{row['category']}] status={row['status']}", 256)})
        return out
    if parts == ["resources", "papers"]:
        for row in query(conn, "SELECT slug,title,year FROM papers ORDER BY slug"):
            out.append({"uri": make_uri("resources", "papers", row["slug"]), "type": "file",
                        "name": row["slug"],
                        "l0": _clip(f"{row['title']} ({row['year'] or '?'})", 256)})
        return out
    if parts == ["resources", "standards"]:
        for row in query(conn, "SELECT slug,title,organization,year FROM standards ORDER BY slug"):
            out.append({"uri": make_uri("resources", "standards", row["slug"]), "type": "file",
                        "name": row["slug"],
                        "l0": _clip(f"{row['title']} — {row['organization'] or ''} ({row['year'] or '?'})", 256)})
        return out
    if parts == ["resources", "pdf"]:
        for doc in library.list_documents(conn, limit=200):
            out.append({"uri": make_uri("resources", "pdf", str(doc["id"])), "type": "file",
                        "name": str(doc["id"]),
                        "l0": _clip(f"{doc.get('title')} [{doc.get('topic') or '-'}] "
                                    f"{doc.get('page_count')} sections", 256)})
        return out
    if parts == ["resources", "cards"]:
        for card in library.list_cards(conn, limit=300):
            out.append({"uri": make_uri("resources", "cards", card["card_key"]), "type": "file",
                        "name": card["card_key"],
                        "l0": _clip(f"[{card.get('kind') or 'general'}] {card.get('title')} "
                                    f"({card.get('status')})", 256)})
        return out
    if parts == ["resources", "experiments"]:
        for row in query(conn, "SELECT id,slug,cipher_slug,method,status FROM experiments ORDER BY id DESC LIMIT 200"):
            out.append({"uri": make_uri("resources", "experiments", str(row["id"])), "type": "file",
                        "name": str(row["id"]),
                        "l0": _clip(f"#{row['id']} {row['cipher_slug']}/{row['method']} "
                                    f"{row['status']} {row['slug']}", 256)})
        return out
    if parts == ["memories", "research"]:
        for row in query(conn, "SELECT id,kind,title,status,cipher_slug,method FROM research_memory "
                               "ORDER BY id DESC LIMIT 300"):
            out.append({"uri": make_uri("memories", "research", str(row["id"])), "type": "file",
                        "name": str(row["id"]),
                        "l0": _clip(f"[{row['kind']}] {row['title']} "
                                    f"({row['cipher_slug'] or '-'}/{row['method'] or '-'})", 256)})
        return out
    if parts == ["skills"]:
        for item in skills.list_skills():
            out.append({"uri": make_uri("skills", item["name"]), "type": "file",
                        "name": item["name"],
                        "l0": _clip(item.get("description") or item["name"], 256)})
        return out
    return out


def _resolve_entry(conn: sqlite3.Connection, parts: List[str]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not parts:
        l0, l1 = _ROOTS[()]
        return {"uri": make_uri(), "context_type": "resource", "kind": "directory",
                "title": l0, "l0": l0, "l1": l1, "l2": l1, "tags": []}, "dir"
    if tuple(parts) in _ROOTS:
        l0, l1 = _ROOTS[tuple(parts)]
        return {"uri": make_uri(*parts), "context_type": "resource", "kind": "directory",
                "title": l0, "l0": l0, "l1": l1, "l2": l1, "tags": []}, "dir"
    if len(parts) == 3 and parts[0] == "resources":
        ns, ident = parts[1], parts[2]
        fn = {
            "ciphers": _cipher_entry,
            "methods": _method_entry,
            "papers": _paper_entry,
            "standards": _standard_entry,
            "pdf": _pdf_entry,
            "cards": _card_entry,
            "experiments": _experiment_entry,
        }.get(ns)
        entry = fn(conn, ident) if fn else None
        if entry:
            return entry, "file"
        if ns == "pdf" and str(ident).isdigit():
            return None, "file"
        return None, None
    if len(parts) == 3 and parts[0] == "memories" and parts[1] == "research":
        entry = _memory_entry(conn, parts[2])
        return entry, "file" if entry else None
    if len(parts) == 2 and parts[0] == "skills":
        entry = _skill_entry(parts[1])
        return entry, "file" if entry else None
    return None, None


def list_dir(conn: sqlite3.Connection, uri: str, *, limit: int = 200) -> Dict[str, Any]:
    parts = parse_uri(uri)
    entry, kind = _resolve_entry(conn, parts)
    if entry is None:
        return {"ok": False, "error": "not found", "uri": uri}
    if kind == "file":
        return {"ok": True, "uri": entry["uri"], "type": "file", "entry": {
            "uri": entry["uri"], "type": "file", "name": parts[-1],
            "l0": entry.get("l0"), "l1": entry.get("l1"),
        }}
    children = _child_entries(conn, parts)[: max(1, int(limit))]
    return {"ok": True, "uri": make_uri(*parts), "type": "dir",
            "l0": entry.get("l0"), "l1": entry.get("l1"), "children": children,
            "child_count": len(children)}


def tree(conn: sqlite3.Connection, uri: str = "", *, depth: int = 2, limit: int = 500) -> Dict[str, Any]:
    parts = parse_uri(uri)
    entry, kind = _resolve_entry(conn, parts)
    if entry is None:
        return {"ok": False, "error": "not found", "uri": uri}
    if kind == "file":
        return {"ok": True, "uri": entry["uri"], "type": "file", "l0": entry.get("l0")}
    seen = [0]

    def build(node_parts: List[str], level: int) -> Dict[str, Any]:
        e, _ = _resolve_entry(conn, node_parts)
        node = {"uri": make_uri(*node_parts), "type": "dir", "l0": e.get("l0") if e else None}
        if level >= depth or seen[0] >= limit:
            return node
        kids = []
        for child in _child_entries(conn, node_parts):
            if seen[0] >= limit:
                break
            seen[0] += 1
            child_parts = parse_uri(child["uri"])
            if child["type"] == "dir":
                kids.append(build(child_parts, level + 1))
            else:
                kids.append({"uri": child["uri"], "type": "file", "name": child.get("name"),
                             "l0": child.get("l0")})
        if kids:
            node["children"] = kids
        return node

    return {"ok": True, **build(parts, 0)}


def stat(conn: sqlite3.Connection, uri: str) -> Dict[str, Any]:
    parts = parse_uri(uri)
    entry, kind = _resolve_entry(conn, parts)
    if entry is None:
        return {"ok": False, "error": "not found", "uri": uri}
    result = {
        "ok": True, "uri": entry.get("uri"), "type": kind,
        "context_type": entry.get("context_type"), "kind": entry.get("kind"),
        "title": entry.get("title"), "updated_at": entry.get("updated_at"),
        "l0": entry.get("l0"), "l1": entry.get("l1"), "tags": entry.get("tags") or [],
    }
    if kind == "dir":
        result["child_count"] = len(_child_entries(conn, parts))
    return result


def abstract(conn: sqlite3.Connection, uri: str) -> Optional[str]:
    parts = parse_uri(uri)
    entry, _ = _resolve_entry(conn, parts)
    return entry.get("l0") if entry else None


def overview(conn: sqlite3.Connection, uri: str) -> Optional[str]:
    parts = parse_uri(uri)
    entry, _ = _resolve_entry(conn, parts)
    return entry.get("l1") if entry else None


def read(conn: sqlite3.Connection, uri: str, *, level: int = 2,
         page_start: Optional[int] = None, page_end: Optional[int] = None,
         max_chars: int = 12000) -> Dict[str, Any]:
    parts = parse_uri(uri)
    entry, kind = _resolve_entry(conn, parts)
    if entry is None:
        return {"ok": False, "error": "not found", "uri": uri}
    if level not in (0, 1, 2):
        raise ValueError("level must be 0, 1 or 2")
    if entry.get("kind") == "pdf_document" and level == 2 and (page_start or page_end):
        pages = library.read_pages(
            conn, int(entry["id"]), page_start=page_start or 1,
            page_end=page_end, max_chars=max_chars,
        )
        return {"ok": pages.get("ok", False), "uri": entry["uri"], "level": 2,
                "type": kind, "content": pages.get("text", ""), "document": pages.get("document"),
                "page_start": pages.get("page_start"), "page_end": pages.get("page_end")}
    if level == 0:
        content = entry.get("l0") or ""
    elif level == 1:
        content = entry.get("l1") or ""
    else:
        content = entry.get("l2") or entry.get("l1") or entry.get("l0") or ""
    if kind == "dir" and level == 2:
        children = _child_entries(conn, parts)
        content = "\n".join(f"- {c['uri']}: {c.get('l0', '')}" for c in children)
    return {
        "ok": True, "uri": entry["uri"], "level": level, "type": kind,
        "context_type": entry.get("context_type"), "kind": entry.get("kind"),
        "content": _clip(content, max_chars) if level == 2 else content,
        "truncated": level == 2 and len(content) > max_chars,
    }


# ---------------------------------------------------------------------------
# Retrieval: directory-aware search + trace
# ---------------------------------------------------------------------------

def _all_entry_stubs(conn: sqlite3.Connection, target_parts: List[str]) -> List[Dict[str, Any]]:
    """Return (uri, entry) for all searchable entries under a target path."""
    stubs: List[Dict[str, Any]] = []

    def add(parts: List[str], entry: Optional[Dict[str, Any]]) -> None:
        if entry:
            stubs.append(entry)

    if not target_parts or target_parts[0] == "resources":
        ns_filter = target_parts[1] if len(target_parts) >= 2 else None
        ident_filter = target_parts[2] if len(target_parts) >= 3 else None
        if ns_filter in (None, "ciphers"):
            slugs = [ident_filter] if ident_filter else [r["slug"] for r in query(conn, "SELECT slug FROM ciphers ORDER BY slug")]
            for slug in slugs:
                add(["resources", "ciphers", slug], _cipher_entry(conn, slug))
        if ns_filter in (None, "methods"):
            slugs = [ident_filter] if ident_filter else [r["slug"] for r in query(conn, "SELECT slug FROM method_cards ORDER BY slug")]
            for slug in slugs:
                add(["resources", "methods", slug], _method_entry(conn, slug))
        if ns_filter in (None, "papers"):
            slugs = [ident_filter] if ident_filter else [r["slug"] for r in query(conn, "SELECT slug FROM papers ORDER BY slug")]
            for slug in slugs:
                add(["resources", "papers", slug], _paper_entry(conn, slug))
        if ns_filter in (None, "standards"):
            slugs = [ident_filter] if ident_filter else [r["slug"] for r in query(conn, "SELECT slug FROM standards ORDER BY slug")]
            for slug in slugs:
                add(["resources", "standards", slug], _standard_entry(conn, slug))
        if ns_filter in (None, "pdf"):
            ids = [ident_filter] if ident_filter else [str(r["id"]) for r in query(conn, "SELECT id FROM pdf_documents ORDER BY id")]
            for doc_id in ids:
                add(["resources", "pdf", doc_id], _pdf_entry(conn, doc_id))
        if ns_filter in (None, "cards"):
            keys = [ident_filter] if ident_filter else [r["card_key"] for r in query(conn, "SELECT card_key FROM knowledge_cards ORDER BY card_key")]
            for key in keys:
                add(["resources", "cards", key], _card_entry(conn, key))
        if ns_filter in (None, "experiments"):
            ids = [ident_filter] if ident_filter else [str(r["id"]) for r in query(conn, "SELECT id FROM experiments ORDER BY id DESC LIMIT 300")]
            for exp_id in ids:
                add(["resources", "experiments", exp_id], _experiment_entry(conn, exp_id))
    if not target_parts or target_parts[0] == "memories":
        if len(target_parts) >= 3 and target_parts[1] == "research":
            ids = [target_parts[2]]
        elif len(target_parts) <= 1 or (len(target_parts) == 2 and target_parts[1] == "research"):
            ids = [str(r["id"]) for r in query(conn, "SELECT id FROM research_memory ORDER BY id DESC LIMIT 300")]
        else:
            ids = []
        for mid in ids:
            add(["memories", "research", mid], _memory_entry(conn, mid))
    if not target_parts or target_parts[0] == "skills":
        names = [target_parts[1]] if len(target_parts) >= 2 else [s["name"] for s in skills.list_skills()]
        for name in names:
            add(["skills", name], _skill_entry(name))
    return stubs


def _search_field(entry: Dict[str, Any], level: Optional[int]) -> str:
    if level == 0:
        return " ".join([str(entry.get("title") or ""), str(entry.get("l0") or "")]).lower()
    if level == 1:
        return " ".join([str(entry.get("title") or ""), str(entry.get("l0") or ""),
                         str(entry.get("l1") or "")]).lower()
    return " ".join([str(entry.get("title") or ""), str(entry.get("l0") or ""),
                     str(entry.get("l1") or ""), str(entry.get("l2") or ""),
                     " ".join(entry.get("tags") or [])]).lower()


def find(
    conn: sqlite3.Connection,
    query: str,
    *,
    target_uri: str = "",
    level: Optional[int] = None,
    limit: int = 10,
    session_id: Optional[int] = None,
    record_trace: bool = True,
) -> Dict[str, Any]:
    q = (query or "").strip()
    if not q:
        return {"ok": True, "query": q, "results": [], "total": 0}
    terms = [t.lower() for t in q.split() if t.strip()]
    target_parts = parse_uri(target_uri) if target_uri else []
    if level is not None and level not in (0, 1, 2):
        raise ValueError("level must be 0, 1 or 2")
    # Stage 1: directory-aware scope selection.  If target is root, prefer
    # namespaces whose directory metadata or direct children match the query.
    scopes: List[List[str]] = []
    if target_parts:
        scopes = [target_parts]
    else:
        dir_hits = []
        for root in (["resources", ns] for ns in ("ciphers", "methods", "papers", "standards", "pdf", "cards", "experiments")):
            kids = _child_entries(conn, root)
            meta = " ".join([root[-1], _ROOTS.get(tuple(root), ("", ""))[0]] + [k.get("l0", "") for k in kids[:200]]).lower()
            score = sum(meta.count(t) for t in terms)
            if score:
                dir_hits.append((score, root))
        dir_hits.sort(key=lambda x: -x[0])
        if dir_hits:
            # Keep top 4 directories and then search inside them.
            scopes = [root for _, root in dir_hits[:4]]
        if len(scopes) < 4:
            for root in (["resources"], ["memories"], ["skills"]):
                if root not in scopes:
                    scopes.append(root)
    candidates: List[Dict[str, Any]] = []
    seen_uris = set()
    for scope in scopes:
        for entry in _all_entry_stubs(conn, scope):
            if entry["uri"] in seen_uris:
                continue
            seen_uris.add(entry["uri"])
            hay = _search_field(entry, level)
            if level is None:
                # For default search, prefer l0/l1/title; include l2 windows at lower weight.
                head = _search_field(entry, 1)
                full = _search_field(entry, 2)
                score = sum(head.count(t) * 3 + full.count(t) for t in terms)
                matched_level = 1 if any(t in head for t in terms) else (2 if any(t in full for t in terms) else 0)
            else:
                score = sum(hay.count(t) for t in terms)
                matched_level = level
            if score <= 0:
                continue
            if entry.get("kind") == "knowledge_card" and entry.get("tags") and "revoked" in entry["tags"]:
                score = max(1, score // 2)
            candidates.append({
                "uri": entry["uri"],
                "context_type": entry.get("context_type", "resource"),
                "kind": entry.get("kind"),
                "title": entry.get("title"),
                "level": matched_level,
                "score": score,
                "abstract": _clip(entry.get("l0"), 256),
                "overview": _clip(entry.get("l1"), 500),
                "tags": entry.get("tags") or [],
            })
    candidates.sort(key=lambda c: (-c["score"], c["uri"]))
    results = candidates[: max(1, int(limit))]
    if record_trace:
        conn.execute(
            "INSERT INTO retrieval_traces (session_id,query,target_uri,level,results_json,result_count,created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (session_id, q, target_uri or None, level, jdump([
                {"uri": r["uri"], "level": r["level"], "score": r["score"]} for r in results
            ]), len(results), utcnow()),
        )
        conn.commit()
    return {
        "ok": True, "query": q, "target_uri": target_uri or None,
        "level": level, "scopes": [make_uri(*s) for s in scopes],
        "results": results, "total": len(results),
        "traced": bool(record_trace),
    }


def list_traces(conn: sqlite3.Connection, limit: int = 20) -> List[Dict[str, Any]]:
    rows = [dict(r) for r in query(conn, "SELECT * FROM retrieval_traces ORDER BY id DESC LIMIT ?",
                                   (max(1, int(limit)),))]
    for row in rows:
        row["results"] = jload(row.pop("results_json", None), [])
    return rows
