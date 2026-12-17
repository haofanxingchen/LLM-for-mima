"""Role/isolation policies and shared agent board."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, Iterable, List, Optional

from . import live_memory
from .db import query, utcnow

ROLES: Dict[str, Dict[str, Any]] = {
    "lead": {
        "isolation": "standard",
        "description": "Campaign lead: sets direction, approves candidates, owns final claims.",
        "allow_tools": None,
    },
    "coordinator": {
        "isolation": "standard",
        "description": "Coordinator: splits work, assigns roles, aggregates evidence and keeps the draft.",
        "allow_tools": None,
    },
    "researcher": {
        "isolation": "standard",
        "description": "Researcher/engineer: builds models, runs experiments, verifies results.",
        "allow_tools": None,
    },
    "steward": {
        "isolation": "standard",
        "description": "Knowledge steward: curates bounded live memory, cards, assumptions and graveyard.",
        "allow_tools": [
            "read_live_memory", "write_live_memory", "memory_status",
            "read_file", "write_file", "run_python", "search_kb",
            "get_cipher", "get_method_card", "list_method_cards",
            "get_research_context", "get_research_memory", "list_evidence",
            "verify_evidence", "search_library_paper", "read_library_paper",
            "list_knowledge_cards", "get_knowledge_card", "revoke_knowledge_card",
            "list_skills", "load_skill", "context_ls", "context_tree",
            "context_read", "context_find", "context_traces",
            "commit_session", "post_board", "read_board", "finish",
        ],
    },
    "clean_room": {
        "isolation": "clean_room",
        "description": "Clean-room explorer: sees only textbook primitives, graveyard and assumptions; must invert shared assumptions.",
        "allow_tools": [
            "read_live_memory", "write_live_memory", "memory_status",
            "read_file", "write_file", "run_python", "list_skills", "load_skill",
            "post_board", "read_board", "finish",
        ],
    },
    "zero_import": {
        "isolation": "zero_import",
        "description": "Independent blind verifier: writes a first-pass verification without reading team results.",
        "allow_tools": [
            "read_file", "write_file", "run_python", "list_skills", "load_skill",
            "submit_review", "finish",
        ],
    },
}

ISOLATION_MODES = ("standard", "clean_room", "zero_import")


def role_policy(role: str = "researcher", isolation_mode: Optional[str] = None) -> Dict[str, Any]:
    role_name = (role or "researcher").lower()
    base = ROLES.get(role_name)
    if base is None:
        raise ValueError(f"unknown role: {role}")
    iso = (isolation_mode or base["isolation"]).lower()
    if iso not in ISOLATION_MODES:
        raise ValueError(f"unknown isolation_mode: {isolation_mode}")
    return {
        "role": role_name,
        "isolation_mode": iso,
        "description": base["description"],
        "allow_tools": base["allow_tools"],
    }


def tool_allowed(name: str, role: str = "researcher", isolation_mode: Optional[str] = None) -> bool:
    policy = role_policy(role, isolation_mode)
    allowed = policy["allow_tools"]
    if allowed is None:
        return True
    return name in allowed


def filter_tool_schemas(schemas: List[Dict[str, Any]], role: str = "researcher",
                        isolation_mode: Optional[str] = None) -> List[Dict[str, Any]]:
    policy = role_policy(role, isolation_mode)
    allowed = policy["allow_tools"]
    if allowed is None:
        return list(schemas)
    out = []
    for schema in schemas:
        fn = schema.get("function") or {}
        if fn.get("name") in allowed:
            out.append(schema)
    return out


def path_allowed(rel: str, isolation_mode: str = "standard",
                 worker_name: Optional[str] = None) -> bool:
    """Visibility of workspace files under each isolation mode."""
    iso = (isolation_mode or "standard").lower()
    if iso == "standard":
        return True
    path = (rel or "").replace("\\", "/").lstrip("./")
    # Always block parent traversal attempts early; the caller also resolves.
    if ".." in path.split("/"):
        return False
    if iso == "clean_room":
        allowed_memory = {f"memory/{name}" for name in live_memory.VISIBILITY["clean_room"]}
        if path in allowed_memory:
            return True
        if worker_name and path.startswith(f"workers/{worker_name}/"):
            return True
        if path.startswith(".sandbox/") or path in ("agent_board.txt",):
            return True
        return False
    if iso == "zero_import":
        if worker_name and path.startswith(f"workers/{worker_name}/"):
            return True
        if path.startswith(".sandbox/"):
            return True
        return False
    return True


def prompt_suffix(role: str = "researcher", isolation_mode: Optional[str] = None,
                  worker_name: Optional[str] = None) -> str:
    policy = role_policy(role, isolation_mode)
    iso = policy["isolation_mode"]
    lines = [
        "",
        "## Role and isolation",
        f"- role: `{policy['role']}`",
        f"- isolation_mode: `{iso}`",
        f"- responsibility: {policy['description']}",
    ]
    if worker_name:
        lines.append(f"- worker_name: `{worker_name}`")
    if iso == "clean_room":
        lines.append(
            "- You may read only `memory/PRIMITIVES.md`, `memory/GRAVEYARD.md`, "
            "`memory/ASSUMPTIONS.md`, and your own `workers/<name>/` directory. "
            "Do not seek team results or shared working files."
        )
    elif iso == "zero_import":
        lines.append(
            "- You are an independent blind verifier. Before submitting your first review, "
            "do not read team results or shared memory; write your own check from the task "
            "statement and submit it with `submit_review`."
        )
    elif policy["role"] == "steward":
        lines.append(
            "- You curate bounded live memory (`PRIMITIVES`, `SYMBOLIC_CARDS`, "
            "`GRAVEYARD`, `ASSUMPTIONS`, `ACTIVE_LEDGER`, `CAMPAIGN_SUMMARY`) within hard budgets."
        )
    return "\n".join(lines) + "\n"


def post_board(conn: sqlite3.Connection, body: str, *, author: str = "agent",
               role: str = "researcher", kind: str = "update",
               session_id: Optional[int] = None) -> Dict[str, Any]:
    text = (body or "").strip()
    if not text:
        raise ValueError("board message body is required")
    cur = conn.execute(
        "INSERT INTO agent_board (session_id,author,role,kind,body,created_at) "
        "VALUES (?,?,?,?,?,?)",
        (session_id, author, role, kind, text[:8000], utcnow()),
    )
    conn.commit()
    return {"ok": True, "id": int(cur.lastrowid)}


def read_board(conn: sqlite3.Connection, *, session_id: Optional[int] = None,
               limit: int = 50) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM agent_board"
    params: list = []
    if session_id is not None:
        sql += " WHERE session_id=?"
        params.append(int(session_id))
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, int(limit)))
    rows = [dict(r) for r in query(conn, sql, params)]
    rows.reverse()
    return rows
