"""Wave-43 Tests: 60/60 Implemented Method Cards, CLI `symagent heatmap`,
Agent Tool #94 (`get_security_heatmap`), MCP Tool #62 (`symagent_security_heatmap`),
and DeepSeek V3/R1 SYSTEM_PROMPT + compact routing invariants.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from symagent import cli, kb, mcp_server
from symagent.agent import loop as loop_lib
from symagent.agent import tools as tools_lib
from symagent.config import DB_PATH
from symagent.db import init_db, query


def test_wave43_60_method_cards_cli_agent94_mcp62(tmp_path: Path):
    db_path = tmp_path / "wave43.sqlite3"
    if DB_PATH.is_file():
        shutil.copy2(DB_PATH, db_path)
        conn = init_db(db_path)
        kb.ingest_all(conn)
    else:
        conn = init_db(db_path)
        kb.ingest_all(conn)

    try:
        # 1. 60/60 implemented method cards (0 unimplemented)
        rows = [dict(r) for r in query(conn, "SELECT slug, status FROM method_cards")]
        assert len(rows) >= 60, f"expected >= 60 method cards, got {len(rows)}"
        unimpl = [r["slug"] for r in rows if r["status"] != "implemented"]
        assert not unimpl, f"found non-implemented method cards: {unimpl}"
        slugs = {r["slug"] for r in rows}
        for s in (
            "tweakable-related-tweakey-cpsat",
            "ultra-low-latency-pac-cache-tbc",
            "automated-cipher-security-dossier",
            "autonomous-prior-art-and-cleanroom-governance",
        ):
            assert s in slugs

        # 2. Agent Tool #94 (`get_security_heatmap`) + DeepSeek compact routing <= 35
        assert len(tools_lib.TOOL_SCHEMAS) >= 94
        assert any(t["function"]["name"] == "get_security_heatmap" for t in tools_lib.TOOL_SCHEMAS)
        assert "get_security_heatmap" in tools_lib.TOOL_GROUPS["research_planning"]
        assert "get_security_heatmap" not in tools_lib.CORE_TOOL_NAMES
        routed, _ = tools_lib.route_tool_schemas("分析 PRESENT 的差分和 S 盒", tools_lib.TOOL_SCHEMAS)
        assert len(routed) <= 35
        assert "get_security_heatmap" in loop_lib.SYSTEM_PROMPT and "可执行方法卡" in loop_lib.SYSTEM_PROMPT

        ctx = tools_lib.ToolContext(conn=conn, workspace=tmp_path)
        tres = tools_lib.execute_tool("get_security_heatmap", {"include_latex": True, "include_csv": True}, ctx)
        assert tres["ok"] is True
        assert tres["result"]["total_ciphers"] >= 372
        assert "\\begin{table*}" in tres["result"]["latex_table"]
        assert "family,ciphers" in tres["result"]["csv"]
    finally:
        conn.close()

    # 3. MCP Tool #62 (`symagent_security_heatmap`)
    assert len(mcp_server.MCP_TOOLS) >= 62
    assert any(t["name"] == "symagent_security_heatmap" for t in mcp_server.MCP_TOOLS)
    mres = mcp_server.call_tool("symagent_security_heatmap", {"include_latex": True}, db_path=db_path)
    assert mres["ok"] is True
    assert mres["total_ciphers"] >= 372
    assert "\\begin{table*}" in mres["latex_table"]

    # 4. CLI `symagent heatmap`
    csv_out = tmp_path / "hm.csv"
    tex_out = tmp_path / "hm.tex"
    rc = cli.main(["heatmap", "--out-csv", str(csv_out), "--out-tex", str(tex_out)])
    assert rc == 0
    assert "family,ciphers" in csv_out.read_text(encoding="utf-8")
    assert "\\begin{table*}" in tex_out.read_text(encoding="utf-8")
