"""Zero-dependency MCP (Model Context Protocol) stdio JSON-RPC 2.0 server for SymAgent.

Enables Antigravity (or any MCP-compatible AI agent) to act as the core
cryptanalysis orchestrator over SymAgent's 100-cipher reference library,
attack-complexity frontier KB, 534 live paper reproductions, All-534-Papers
Knowledge Graph, 14-SPN / CipherDAG formal solvers, and long-horizon autonomous
discovery missions.

Launch with:
    symagent mcp
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import graph as graph_lib
from . import health, kb, living_memory, long_horizon
from .analysis import model_exporter, paper_repro_suite, spn_ciphers
from .analysis.registry import run_search
from .config import DB_PATH, load_config
from .db import init_db

PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "symagent_search_kb",
        "description": "Search SymAgent's symmetric cryptanalysis KB (100 verified ciphers, 534 papers, 595 SKILL.md playbooks, 301 attack complexity records, 68 standards, 45 method cards).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query (cipher name, attack type, paper topic, etc.)"},
                "kind": {"type": "string", "description": "Optional filter: all, cipher, paper, skill, attack", "default": "all"},
                "limit": {"type": "integer", "default": 8},
            },
            "required": ["query"],
        },
    },
    {
        "name": "symagent_cipher_frontier",
        "description": "Get the latest published best-known attack complexity frontier, paper provenance, security margin %, and attack table for a cipher (or summary for all 100 ciphers if cipher is omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Cipher slug (e.g., aes-gcm, mantis, gift-cofb, kasumi, mimc). Omit to list all 100 ciphers."},
            },
        },
    },
    {
        "name": "symagent_verify_kat",
        "description": "Run live Known Answer Test (KAT) verification for a specific cipher or all 100 verified ciphers (251 KAT vectors).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional cipher slug to verify."},
            },
        },
    },
    {
        "name": "symagent_run_analysis",
        "description": "Execute a live cryptanalysis engine (CP-SAT/MILP/SMT trail search, division-property, impossible-differential, zero-correlation-linear, boomerang, differential-linear, key-recovery, or frontier analyzer).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string"},
                "method": {"type": "string", "default": "differential"},
                "rounds": {"type": "integer", "default": 4},
                "timeout": {"type": "number", "default": 15.0},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_reproduce_paper",
        "description": "Run any of SymAgent's 534 live-verifiable paper reproductions by paper slug or skill name, or list available reproductions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paper": {"type": "string", "description": "Paper slug or skill name. Omit to return reproduction stats and sample list."},
            },
        },
    },
    {
        "name": "symagent_export_model",
        "description": "Compile a CipherDAG preset (all 14 unified SPN ciphers: present/gift/rectangle/skinny/led/midori/prince/mantis/qarma64/craft/noekeon/serpent/gift-cofb/photon + speck32/alzette/lblock-feistel) into DIMACS CNF, SMT-LIB2 (QF_BV), CPLEX LP, and MiniZinc with live PySAT & Z3 verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset": {"type": "string", "default": "present", "description": "CipherDAG preset slug."},
                "rounds": {"type": "integer", "default": 2},
                "verify_live": {"type": "boolean", "default": True},
                "include_content": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_paper_graph",
        "description": "Query SymAgent's All-534-Papers Knowledge Graph (stats, analytics, or subgraph filtered by cipher, method, or paper slug).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional cipher slug to list connected papers and methods."},
                "method": {"type": "string", "description": "Optional analysis method slug to filter connected papers."},
                "paper": {"type": "string", "description": "Optional paper slug to inspect its full graph neighborhood and lineage."},
                "limit": {"type": "integer", "default": 25},
            },
        },
    },
    {
        "name": "symagent_spn_suite",
        "description": "Inspect supported unified SPN ciphers (14 ciphers) or run advanced CP-SAT cryptanalysis (differential, linear, integral, impossible-differential, zero-correlation-linear, boomerang, differential-linear, key-recovery).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "SPN cipher slug (omit to list all 14 unified SPN ciphers and block sizes)."},
                "method": {"type": "string", "default": "differential"},
                "rounds": {"type": "integer", "default": 2},
                "timeout": {"type": "number", "default": 15.0},
            },
        },
    },
    {
        "name": "symagent_mission_start",
        "description": "Start a persistent long-horizon autonomous cryptanalysis exploration mission that iteratively tests probes until a verified discovery is found or budget finishes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal": {"type": "string", "description": "Research objective"},
                "cipher": {"type": "string", "description": "Target cipher slug"},
                "direction": {"type": "string", "default": "auto", "description": "auto, differential, linear, differential-linear, integral, cube, algebraic"},
                "max_iterations": {"type": "integer", "default": 20},
                "stop_on_discovery": {"type": "boolean", "default": True},
                "background": {"type": "boolean", "default": False, "description": "If true, run in background daemon thread and return immediately."},
                "initial_steps": {"type": "integer", "default": 3, "description": "Steps to execute synchronously when background=false."},
            },
            "required": ["goal", "cipher"],
        },
    },
    {
        "name": "symagent_mission_step",
        "description": "Advance an existing long-horizon exploration mission by N autonomous iterations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mission_id": {"type": "integer"},
                "steps": {"type": "integer", "default": 5},
            },
            "required": ["mission_id"],
        },
    },
    {
        "name": "symagent_mission_status",
        "description": "Inspect status, attempts, and discoveries of a specific mission (or list all missions if mission_id is omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mission_id": {"type": "integer"},
            },
        },
    },
    {
        "name": "symagent_mission_stop",
        "description": "Cleanly stop a running long-horizon autonomous exploration mission.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mission_id": {"type": "integer"},
            },
            "required": ["mission_id"],
        },
    },
    {
        "name": "symagent_living_memory",
        "description": "Read or append to SymAgent's bounded living memory (PRIMITIVES, SYMBOLIC_CARDS, GRAVEYARD, ASSUMPTIONS).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["read", "append"], "default": "read"},
                "section": {"type": "string", "default": "SYMBOLIC_CARDS"},
                "entry": {"type": "string"},
            },
        },
    },
]


def call_tool(name: str, arguments: Dict[str, Any], *, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Dispatch a single MCP tool call and return a JSON-serializable result dict."""
    path = db_path or DB_PATH
    conn = init_db(path)
    try:
        args = arguments or {}
        if name == "symagent_search_kb":
            q = str(args.get("query") or "").strip()
            kind = str(args.get("kind") or "all").strip()
            limit = max(1, min(30, int(args.get("limit") or 8)))
            return kb.search(conn, q, kind=None if kind == "all" else kind, limit=limit)

        if name == "symagent_cipher_frontier":
            c = str(args.get("cipher") or "").strip()
            if c:
                return long_horizon.get_cipher_attack_frontier(conn, c)
            frontiers = long_horizon.list_all_attack_frontiers(conn)
            return {"count": len(frontiers), "frontiers": frontiers}

        if name == "symagent_verify_kat":
            c = str(args.get("cipher") or "").strip() or None
            return health.verify_vectors(conn, cipher=c)

        if name == "symagent_run_analysis":
            c = str(args["cipher"]).strip().lower()
            method = str(args.get("method") or "differential").strip().lower()
            rounds = int(args.get("rounds") or 4)
            timeout = float(args.get("timeout") or 15.0)
            try:
                return run_search(c, method, rounds, timeout=timeout)
            except Exception:
                # Fall back to long_horizon frontier analyzer probe
                status, score, is_disc, summary, metrics = long_horizon._execute_probe(
                    conn, "frontier_analyzer", {"cipher": c, "round_scale": max(1, rounds // 2)}
                )
                return {"status": status, "score": score, "is_discovery": is_disc, "summary": summary, "metrics": metrics}

        if name == "symagent_reproduce_paper":
            p = str(args.get("paper") or "").strip()
            if not p:
                return {
                    "stats": paper_repro_suite.reproduction_stats(),
                    "sample": paper_repro_suite.list_reproductions()[:20],
                }
            return paper_repro_suite.run_reproduction(p)

        if name == "symagent_export_model":
            preset = str(args.get("preset") or "present").strip().lower()
            rounds = max(1, min(6, int(args.get("rounds") or 2)))
            verify_live = bool(args.get("verify_live", True))
            include_content = bool(args.get("include_content", False))
            return model_exporter.export_all_formats(
                preset, rounds=rounds, verify_live=verify_live, include_content=include_content
            )

        if name == "symagent_paper_graph":
            pkg = graph_lib.build_paper_knowledge_graph(conn)
            limit = max(1, min(100, int(args.get("limit") or 25)))
            cipher_q = str(args.get("cipher") or "").strip().lower()
            method_q = str(args.get("method") or "").strip().lower()
            paper_q = str(args.get("paper") or "").strip()
            if not (cipher_q or method_q or paper_q):
                return {"stats": pkg["stats"], "analytics": pkg["analytics"]}
            nodes_by_id = {n["id"]: n for n in pkg["nodes"]}
            if paper_q:
                pid = paper_q if paper_q.startswith("paper:") else f"paper:{paper_q}"
                node = nodes_by_id.get(pid)
                if not node:
                    raise KeyError(f"paper not found in knowledge graph: {paper_q}")
                neighbors = []
                for e in pkg["edges"]:
                    if e["source"] == pid and e["target"] in nodes_by_id:
                        neighbors.append({"relation": e["type"], "direction": "out", "node": nodes_by_id[e["target"]]})
                    elif e["target"] == pid and e["source"] in nodes_by_id:
                        neighbors.append({"relation": e["type"], "direction": "in", "node": nodes_by_id[e["source"]]})
                return {"paper": node, "neighbor_count": len(neighbors), "neighbors": neighbors[:limit]}
            paper_ciphers: Dict[str, set] = {}
            paper_methods: Dict[str, set] = {}
            for e in pkg["edges"]:
                src, tgt, etype = e["source"], e["target"], e["type"]
                if src.startswith("paper:"):
                    if etype in ("analyzes", "mentions") and tgt.startswith("cipher:"):
                        paper_ciphers.setdefault(src, set()).add(tgt.split(":", 1)[1].lower())
                    elif etype == "uses_method" and tgt.startswith("method:"):
                        paper_methods.setdefault(src, set()).add(tgt.split(":", 1)[1].lower())
            matched = []
            for n in pkg["nodes"]:
                if n["type"] != "paper":
                    continue
                meta = n.get("meta") or {}
                c_set = set(paper_ciphers.get(n["id"], set())) | {
                    str(x).lower() for x in (meta.get("repro_ciphers") or meta.get("ciphers") or [])
                }
                m_set = set(paper_methods.get(n["id"], set())) | {
                    str(x).lower() for x in (meta.get("methods") or [])
                }
                if cipher_q and cipher_q not in c_set:
                    continue
                if method_q and method_q not in m_set:
                    continue
                matched.append({
                    "slug": meta.get("slug"),
                    "title": n.get("label"),
                    "year": meta.get("year"),
                    "verified": meta.get("verified"),
                    "ciphers": sorted(c_set),
                    "methods": sorted(m_set),
                    "skill_name": meta.get("skill_name"),
                })
            matched.sort(key=lambda x: (-(x.get("year") or 0), str(x.get("slug") or "")))
            return {
                "filter": {"cipher": cipher_q or None, "method": method_q or None},
                "matched_count": len(matched),
                "papers": matched[:limit],
            }

        if name == "symagent_spn_suite":
            c = str(args.get("cipher") or "").strip().lower()
            if not c:
                return {
                    "count": len(spn_ciphers.ALL_SPN_SPECS),
                    "ciphers": [
                        {
                            "slug": slug,
                            "name": spec.name,
                            "block_bits": spec.block_bits,
                            "sbox_bits": spec.sbox_bits,
                            "is_bit_permutation": spec.perm is not None,
                        }
                        for slug, spec in spn_ciphers.ALL_SPN_SPECS.items()
                    ],
                    "methods": [
                        "differential", "linear", "integral",
                        "impossible-differential", "zero-correlation-linear",
                        "boomerang", "differential-linear", "key-recovery",
                    ],
                }
            method = str(args.get("method") or "differential").strip().lower()
            rounds = max(1, min(10, int(args.get("rounds") or 2)))
            timeout = float(args.get("timeout") or 15.0)
            extra = {"engine": "cpsat"} if method == "differential" and c in ("qarma64", "serpent") else {}
            if method == "integral":
                extra["bits"] = [0, 1]
            return run_search(c, method, rounds, timeout=timeout, **extra)

        if name == "symagent_mission_start":
            m = long_horizon.create_mission(
                conn,
                goal=str(args["goal"]),
                cipher_slug=str(args["cipher"]),
                direction=str(args.get("direction") or "auto"),
                max_iterations=int(args.get("max_iterations") or 20),
                stop_on_discovery=bool(args.get("stop_on_discovery", True)),
            )
            if bool(args.get("background")):
                return long_horizon.start_mission_background(path, int(m["id"]))
            steps = max(1, min(50, int(args.get("initial_steps") or 3)))
            return long_horizon.run_mission(conn, int(m["id"]), max_steps=steps)

        if name == "symagent_mission_step":
            return long_horizon.run_mission(
                conn, int(args["mission_id"]), max_steps=max(1, min(100, int(args.get("steps") or 5)))
            )

        if name == "symagent_mission_status":
            mid = args.get("mission_id")
            if mid is not None:
                return long_horizon.get_mission(conn, int(mid))
            return {"missions": long_horizon.list_missions(conn)}

        if name == "symagent_mission_stop":
            return long_horizon.stop_mission(conn, int(args["mission_id"]))

        if name == "symagent_living_memory":
            act = str(args.get("action") or "read").strip().lower()
            sec = str(args.get("section") or "SYMBOLIC_CARDS").strip()
            if act == "append":
                entry = str(args.get("entry") or "").strip()
                return living_memory.append_entry(sec, entry)
            return living_memory.read_section(sec)

        raise KeyError(f"unknown MCP tool: {name}")
    finally:
        conn.close()


def handle_jsonrpc(req: Dict[str, Any], *, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Process one MCP JSON-RPC 2.0 request object and return a response object (or None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        cfg = load_config()
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "symagent-mcp",
                    "version": str(cfg.get("platform", {}).get("version") or "0.4.0"),
                },
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") or {}
        try:
            res = call_tool(tname, targs, db_path=db_path)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(*, db_path: Optional[Path] = None) -> int:
    """Run the MCP JSON-RPC 2.0 server over stdin/stdout (newline-delimited JSON)."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc(req, db_path=db_path)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
