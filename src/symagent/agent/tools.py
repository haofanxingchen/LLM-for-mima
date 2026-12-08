from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import kb
from ..analysis.registry import run_search
from ..config import ROOT, WORKSPACE_DIR
from ..research import pipeline


TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "search_kb",
            "description": "Search the symmetric-cryptography knowledge base (ciphers, papers, attack records, code templates).",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}, "limit": {"type": "integer", "default": 10}},
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_cipher",
            "description": "Get the full structured record for one cipher, including variants, S-boxes, test vectors and benchmark attacks.",
            "parameters": {
                "type": "object",
                "properties": {"slug": {"type": "string", "description": "e.g. present, speck, sm4, aes"}},
                "required": ["slug"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_differential",
            "description": "Run the built-in SAT differential-characteristic search for one reduced-round target. Returns a verified trail if available.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "rounds": {"type": "integer"},
                    "objective": {"type": "string", "enum": ["weight", "active"], "default": "weight"},
                    "timeout": {"type": "number", "default": 60},
                },
                "required": ["rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_experiment",
            "description": "Run a full recorded experiment (plan -> search -> verify -> database -> report) for a range of rounds.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cipher": {"type": "string", "default": "present"},
                    "method": {"type": "string", "default": "differential"},
                    "max_rounds": {"type": "integer", "default": 4},
                    "objective": {"type": "string", "enum": ["weight", "active"], "default": "weight"},
                    "timeout": {"type": "number", "default": 30},
                },
                "required": ["cipher", "max_rounds"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_experiments",
            "description": "List recent experiments stored in the platform database.",
            "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "default": 10}}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_experiment",
            "description": "Get one experiment with runs, results, benchmark comparison and report path.",
            "parameters": {
                "type": "object",
                "properties": {"ident": {"type": "string", "description": "numeric id or slug"}},
                "required": ["ident"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a UTF-8 text file inside the agent workspace.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a UTF-8 text file inside the agent workspace.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_python",
            "description": "Execute a short Python script inside the agent workspace and return stdout/stderr. Use for experiments and solver prototypes.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "timeout": {"type": "number", "default": 120},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Finish the research session and return a concise summary.",
            "parameters": {
                "type": "object",
                "properties": {"summary": {"type": "string"}},
                "required": ["summary"],
            },
        },
    },
]


@dataclass
class ToolContext:
    conn: sqlite3.Connection
    workspace: Path = WORKSPACE_DIR

    def _safe(self, path: str) -> Path:
        root = self.workspace.resolve()
        target = (root / path).resolve()
        if root != target and root not in target.parents:
            raise ValueError("path escapes the agent workspace")
        target.parent.mkdir(parents=True, exist_ok=True)
        return target


def execute_tool(name: str, arguments: Dict[str, Any], ctx: ToolContext) -> Dict[str, Any]:
    if name == "search_kb":
        return {"ok": True, "result": kb.search(ctx.conn, arguments["query"], int(arguments.get("limit", 10)))}
    if name == "get_cipher":
        record = kb.get_cipher(ctx.conn, arguments["slug"].lower())
        return {"ok": bool(record), "result": record}
    if name == "search_differential":
        result = run_search(
            arguments.get("cipher", "present"),
            "differential",
            int(arguments["rounds"]),
            objective=arguments.get("objective", "weight"),
            timeout=float(arguments.get("timeout", 60)),
        )
        return {"ok": result.get("status") in ("optimal", "feasible"), "result": result}
    if name == "run_experiment":
        exp = pipeline.run_experiment(
            ctx.conn,
            arguments.get("cipher", "present"),
            arguments.get("method", "differential"),
            int(arguments["max_rounds"]),
            objective=arguments.get("objective", "weight"),
            timeout=float(arguments.get("timeout", 30)),
        )
        return {
            "ok": True,
            "result": {
                "id": exp["id"],
                "slug": exp["slug"],
                "status": exp.get("status"),
                "best_result": exp.get("best_result"),
                "benchmark_comparison": exp.get("benchmark_comparison"),
                "report_path": exp.get("report_path"),
            },
        }
    if name == "list_experiments":
        return {"ok": True, "result": pipeline.list_experiments(ctx.conn, int(arguments.get("limit", 10)))}
    if name == "get_experiment":
        exp = pipeline.get_experiment(ctx.conn, str(arguments["ident"]))
        return {"ok": bool(exp), "result": exp}
    if name == "read_file":
        path = ctx._safe(arguments["path"])
        return {"ok": True, "result": path.read_text(encoding="utf-8", errors="replace")}
    if name == "write_file":
        path = ctx._safe(arguments["path"])
        path.write_text(arguments["content"], encoding="utf-8")
        return {"ok": True, "result": f"wrote {path}"}
    if name == "run_python":
        code = arguments["code"]
        timeout = float(arguments.get("timeout", 120))
        path = ctx._safe(f"agent_snippet_{int(time.time())}.py")
        path.write_text(code, encoding="utf-8")
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), env.get("PYTHONPATH", "")])
        try:
            proc = subprocess.run(
                [sys.executable, str(path)],
                cwd=str(ctx.workspace.resolve()),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "result": {"stdout": "", "stderr": f"timeout after {timeout}s"}}
        return {
            "ok": proc.returncode == 0,
            "result": {"returncode": proc.returncode, "stdout": proc.stdout[-12000:], "stderr": proc.stderr[-8000:]},
        }
    if name == "finish":
        return {"ok": True, "result": {"finished": True, "summary": arguments.get("summary", "")}}
    return {"ok": False, "result": f"unknown tool: {name}"}
