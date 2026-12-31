"""Wave-57 tests: Agent Tools #97-99, MCP 2.9 #65-67, CLI pick/auto/briefing/batch-audit & DeepSeek parity."""

from __future__ import annotations

import json

import pytest

from symagent import cli, db, mcp_server
from symagent.agent import loop as agent_loop
from symagent.agent import tools as agent_tools
from symagent.web.app import create_app


@pytest.fixture(scope="module")
def conn():
    c = db.init_db()
    yield c
    c.close()


def test_agent_tools_99_and_deepseek_routing_budget(conn):
    names = [t["function"]["name"] for t in agent_tools.TOOL_SCHEMAS]
    assert len(names) >= 99
    for req in ("smart_cipher_picker", "auto_analyze_cipher", "get_daily_research_briefing"):
        assert req in names
        assert req in agent_loop.READ_ONLY_TOOLS

    # DeepSeek compact tool routing budget check (must stay <= 35)
    routed = agent_tools.route_tool_schemas("分析 PRESENT 的差分和 S 盒", agent_tools.TOOL_SCHEMAS)
    assert len(routed) <= 35

    # Direct execution of all 3 new Agent tools
    ctx = agent_tools.ToolContext(conn=conn)
    r1 = agent_tools.execute_tool("smart_cipher_picker", {"resolve": "国密SM4"}, ctx)
    assert r1["ok"] is True
    assert r1["result"]["cipher"]["slug"] == "sm4"

    r2 = agent_tools.execute_tool("auto_analyze_cipher", {"cipher": "Triple-DES", "depth": "quick"}, ctx)
    assert r2["ok"] is True
    assert r2["result"]["cipher"]["slug"] == "3des"
    assert r2["result"]["migration"]["needs_migration"] is True

    r3 = agent_tools.execute_tool("get_daily_research_briefing", {"mode": "briefing"}, ctx)
    assert r3["ok"] is True
    assert r3["result"]["kb_health"]["ciphers"] >= 380

    # DeepSeek SYSTEM_PROMPT parity
    sp = agent_loop.SYSTEM_PROMPT
    assert "99 个 Agent 工具" in sp
    assert "67 个原生 MCP 2.9 工具" in sp
    assert "cipher_action_index" in sp
    assert "auto_analyze_cipher" in sp


def test_mcp_tools_67_and_dispatch():
    mcp_names = [t["name"] for t in mcp_server.MCP_TOOLS]
    assert len(mcp_names) >= 67
    for req in ("symagent_smart_pick", "symagent_auto_analyze", "symagent_daily_briefing"):
        assert req in mcp_names

    r1 = mcp_server.call_tool("symagent_smart_pick", {"status": "hot", "solver": "spn_cpsat", "limit": 10})
    assert r1["ok"] is True
    assert r1["total_matched"] >= 5

    r2 = mcp_server.call_tool("symagent_auto_analyze", {"cipher": "FIPS 197", "depth": "quick"})
    assert r2["ok"] is True
    assert r2["cipher"]["slug"] == "aes"

    r3 = mcp_server.call_tool("symagent_daily_briefing", {"mode": "batch_audit", "ciphers": "国密SM4,MD5"})
    assert r3["ok"] is True
    assert r3["summary"]["total"] == 2
    assert r3["summary"]["deprecated_count"] == 1


def test_cli_pick_auto_briefing_batch_audit(capsys):
    rc1 = cli.main(["pick", "--resolve", "国密SM4", "--json"])
    assert rc1 == 0
    d1 = json.loads(capsys.readouterr().out)
    assert d1["cipher"]["slug"] == "sm4"

    rc2 = cli.main(["auto", "Triple-DES", "--depth", "quick", "--json"])
    assert rc2 == 0
    d2 = json.loads(capsys.readouterr().out)
    assert d2["cipher"]["slug"] == "3des"
    assert d2["migration"]["needs_migration"] is True

    rc3 = cli.main(["briefing", "--json"])
    assert rc3 == 0
    d3 = json.loads(capsys.readouterr().out)
    assert d3["kb_health"]["ciphers"] >= 380

    rc4 = cli.main(["batch-audit", "--ciphers", "国密SM4,MD5", "--json"])
    assert rc4 == 0
    d4 = json.loads(capsys.readouterr().out)
    assert d4["summary"]["deprecated_count"] == 1


def test_global_nav_and_quick_jump_include_auto_analyze_and_briefing():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as cl:
        home = cl.get("/").get_data(as_text=True)
        assert "/auto-analyze" in home
        assert "/briefing" in home

        qj = cl.get("/api/quick-jump?q=简报").get_json()
        assert any(it["url"] == "/briefing" for it in qj["items"])

        qj2 = cl.get("/api/quick-jump?q=全自动").get_json()
        assert any(it["url"] == "/auto-analyze" for it in qj2["items"])
