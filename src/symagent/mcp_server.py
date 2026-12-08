"""Minimal MCP (Model Context Protocol) stdio server.

Exposes the knowledge base and experiment runner to OpenCode / Codex and any
other MCP-capable client.  The implementation intentionally uses only the
standard library JSON-RPC subset needed for tools.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional

from . import __version__
from .agent.tools import TOOL_SCHEMAS, ToolContext, execute_tool
from .db import init_db

PROTOCOL_VERSION = "2024-11-05"


def _mcp_tools() -> list[Dict[str, Any]]:
    tools = []
    for item in TOOL_SCHEMAS:
        fn = item["function"]
        tools.append(
            {
                "name": fn["name"],
                "description": fn.get("description", ""),
                "inputSchema": fn.get("parameters", {"type": "object", "properties": {}}),
            }
        )
    return tools


def _response(id_value: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": id_value, "result": result}


def _error(id_value: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": id_value, "error": {"code": code, "message": message}}


def _handle(request: Dict[str, Any], ctx: ToolContext) -> Optional[Dict[str, Any]]:
    method = request.get("method")
    id_value = request.get("id")
    params = request.get("params") or {}

    if method == "initialize":
        return _response(
            id_value,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "symagent", "version": __version__},
            },
        )
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return _response(id_value, {})
    if method == "tools/list":
        return _response(id_value, {"tools": _mcp_tools()})
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        result = execute_tool(name, args, ctx)
        text = json.dumps(result, ensure_ascii=False)
        return _response(
            id_value,
            {"content": [{"type": "text", "text": text}], "isError": not bool(result.get("ok", False))},
        )
    return _error(id_value, -32601, f"method not found: {method}")


def main() -> None:
    conn = init_db()
    ctx = ToolContext(conn=conn)
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            request = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps(_error(None, -32700, f"parse error: {exc}")) + "\n")
            sys.stdout.flush()
            continue
        try:
            response = _handle(request, ctx)
        except Exception as exc:  # pragma: no cover - defensive
            response = _error(request.get("id"), -32603, f"internal error: {exc}")
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
