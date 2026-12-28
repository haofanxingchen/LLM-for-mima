"""Phase 8 end-to-end tests for /attack-rounds Web UI, Workbench engines, CLI subcommands, Copilot intents, Agent tools, and MCP Server 2.0 (19 tools)."""

from __future__ import annotations

import json
from pathlib import Path

from symagent import cli, copilot, mcp_server, web_console
from symagent.agent import tools as agent_tools
from symagent.config import DB_PATH
from symagent.db import init_db
from symagent.web.app import create_app


def test_attack_rounds_web_dashboard_and_exports():
    app = create_app(DB_PATH)
    client = app.test_client()

    # HTML dashboard renders all 130 ciphers and nav link
    resp = client.get("/attack-rounds")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "全 130 种对称密码算法攻击轮数与论文出处总览" in html
    assert "princev2" in html
    assert "monolith" in html
    assert "/api/attack-rounds.csv" in html

    # JSON export API
    jresp = client.get("/api/attack-rounds.json")
    assert jresp.status_code == 200
    jdata = jresp.get_json()
    assert jdata["count"] >= 130
    assert jdata["with_paper_provenance"] == jdata["count"]
    assert len(jdata["items"]) == jdata["count"]

    # CSV export API
    cresp = client.get("/api/attack-rounds.csv")
    assert cresp.status_code == 200
    assert "text/csv" in cresp.content_type
    csv_text = cresp.get_data(as_text=True)
    lines = [ln for ln in csv_text.splitlines() if ln.strip()]
    assert len(lines) >= 131
    assert "cipher_slug" in lines[0] and "best_source_title" in lines[0]

    # Home & Workbench pages render cleanly with live dynamic counts
    hresp = client.get("/")
    assert hresp.status_code == 200
    assert "⚔️ 攻击轮数" in hresp.get_data(as_text=True)

    wresp = client.get("/workbench")
    assert wresp.status_code == 200
    whtml = wresp.get_data(as_text=True)
    assert "tab-advanced" in whtml
    assert "602 篇论文一键复现" in whtml


def test_workbench_six_new_engine_actions():
    conn = init_db(DB_PATH)
    try:
        cat = web_console.get_workbench_catalog(conn)
        assert len(cat["spn_ciphers"]) >= 18
        assert len(cat["dag_presets"]) >= 26
        assert len(cat["sboxes_8bit"]) >= 19
        assert len(cat["repro_papers"]) >= 602

        r_hull = web_console.run_workbench_action(conn, "spn_hull", {"cipher": "present", "rounds": 2, "max_trails": 6})
        assert r_hull["ok"] is True
        assert r_hull["data"]["trail_count"] >= 1

        r_reb = web_console.run_workbench_action(conn, "rebound_analyze", {"cipher": "skinny", "inbound_rounds": 2})
        assert r_reb["ok"] is True

        r_mitm = web_console.run_workbench_action(conn, "mitm_analyze", {"preset": "present", "rounds": 3, "key_bits": 128})
        assert r_mitm["ok"] is True
        assert "time_log2" in r_mitm["data"]["mitm_estimate"]

        r_emp = web_console.run_workbench_action(
            conn, "empirical_verify",
            {"cipher": "present", "mode": "diff", "rounds": 1, "input_diff": "0xf", "output_diff": "0x1", "samples": 512, "seed": 42},
        )
        assert r_emp["ok"] is True

        r_sb8 = web_console.run_workbench_action(conn, "audit_8bit_sboxes", {})
        assert r_sb8["ok"] is True
        assert len(r_sb8["data"]["items"]) >= 19

        r_sb8_one = web_console.run_workbench_action(conn, "audit_8bit_sboxes", {"name": "aes"})
        assert r_sb8_one["ok"] is True
        assert r_sb8_one["data"]["differential_uniformity"] == 4
        assert r_sb8_one["data"]["nonlinearity"] == 112

        r_prove = web_console.run_workbench_action(
            conn, "dag_prove", {"preset": "present", "mode": "impossible", "rounds": 1, "input_value": "0x1", "output_value": "0x1"}
        )
        assert r_prove["ok"] is True
        assert "status" in r_prove["data"]
    finally:
        conn.close()


def test_phase8_cli_subcommands(capsys):
    for argv, key in [
        (["spn-hull", "present", "--rounds", "2", "--max-trails", "6", "--json"], "trail_count"),
        (["rebound", "skinny", "--inbound", "2", "--json"], "total_rounds"),
        (["mitm-dag", "present", "--rounds", "3", "--json"], "mitm_estimate"),
        (["empirical-verify", "present", "--rounds", "1", "--samples", "512", "--json"], "samples"),
        (["audit-sboxes-8bit", "--name", "aes", "--json"], "nonlinearity"),
        (["dag-prove", "present", "--rounds", "1", "--json"], "status"),
    ]:
        rc = cli.main(argv)
        assert rc == 0
        out = capsys.readouterr().out
        parsed = json.loads(out)
        assert key in parsed


def test_mcp_server_2_0_nineteen_tools():
    resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=DB_PATH)
    tools = resp["result"]["tools"]
    names = {t["name"] for t in tools}
    assert len(tools) == 19
    for expected in (
        "symagent_spn_hull",
        "symagent_rebound_analyze",
        "symagent_mitm_analyze",
        "symagent_empirical_verify",
        "symagent_audit_8bit_sboxes",
        "symagent_dag_prove",
    ):
        assert expected in names

    # Invoke new MCP tools via JSON-RPC
    for tname, targs in [
        ("symagent_spn_hull", {"cipher": "princev2", "rounds": 2, "max_trails": 6}),
        ("symagent_rebound_analyze", {"cipher": "klein", "inbound_rounds": 2}),
        ("symagent_mitm_analyze", {"preset": "simon32", "rounds": 3, "key_bits": 64}),
        ("symagent_empirical_verify", {"cipher": "present", "mode": "diff", "rounds": 1, "samples": 512}),
        ("symagent_audit_8bit_sboxes", {"name": "monolith8"}),
        ("symagent_dag_prove", {"preset": "present", "mode": "zero-correlation", "rounds": 1}),
    ]:
        call_resp = mcp_server.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tname, "arguments": targs}},
            db_path=DB_PATH,
        )
        assert call_resp["result"]["isError"] is False
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        assert isinstance(payload, dict)


def test_copilot_and_agent_tools_phase8_routing():
    conn = init_db(DB_PATH)
    try:
        ctx = agent_tools.ToolContext(conn=conn)
        r = agent_tools.execute_tool(
            "run_advanced_primitive",
            {"primitive": "audit_8bit_sboxes", "cipher": "aes", "params": {"name": "khazad"}},
            ctx,
        )
        assert r["ok"] is True
        assert r["result"]["is_involution"] is True

        # Copilot end-to-end local execution of new intents
        res1 = copilot.execute_copilot_request(
            conn,
            "运行全部 19 个真实 8-bit S 盒的 FWHT 与 Möbius ANF 密码学指标全量审计",
            mode="local",
        )
        assert res1["status"] == "completed"
        assert any(s["arguments"].get("primitive") == "audit_8bit_sboxes" for s in res1["steps"])

        res2 = copilot.execute_copilot_request(
            conn,
            "估计 PRINCEv2 2 轮差分壳多轨迹聚类增益，并对 SKINNY 执行 2 轮 Rebound 回弹分析",
            mode="local",
        )
        assert res2["status"] == "completed"
        prims = [s["arguments"].get("primitive") for s in res2["steps"] if s["tool"] == "run_advanced_primitive"]
        assert "spn_hull_clustering" in prims
        assert "rebound_analyze" in prims
    finally:
        conn.close()
