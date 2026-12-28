"""Phase 14 regression tests: Wave 2 UI/CLI/MCP/Copilot/Agent integration + 145-cipher KB & 115 standards."""
from __future__ import annotations

import json

from symagent import cli, copilot, kb, mcp_server, web_console
from symagent.agent import tools as agent_tools
from symagent.db import init_db
from symagent.web.app import create_app


def _make_db(tmp_path):
    db_path = tmp_path / "phase14.sqlite3"
    conn = init_db(db_path)
    st = kb.ingest_all(conn)
    return db_path, conn, st


def test_phase14_kb_counts_and_mcp_23_tools(tmp_path):
    db_path, conn, st = _make_db(tmp_path)
    conn.close()
    assert st["ciphers"] >= 145
    assert st["papers"] >= 632
    assert st["attacks"] >= 383
    assert st["standards"] >= 115
    assert st["code_templates"] >= 82
    assert st["skills"] >= 693

    # MCP Server 2.1 exposes >= 23 tools
    resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    tool_names = {t["name"] for t in resp["result"]["tools"]}
    assert len(tool_names) >= 23
    for expected in (
        "symagent_wide_trail",
        "symagent_conditional_cube",
        "symagent_fault_sidechannel",
        "symagent_quantum_eval",
    ):
        assert expected in tool_names

    # Live calls to all 4 new MCP tools
    wt = mcp_server.call_tool("symagent_wide_trail", {"slug": "aes", "rounds": 4}, db_path=db_path)
    assert wt["verified"] is True
    assert wt["matrix"]["is_mds"] is True
    assert wt["wide_trail_bound"]["min_active_sboxes"] == 25

    cc = mcp_server.call_tool("symagent_conditional_cube", {"cipher": "ascon", "rounds": 3, "cube_dim": 4}, db_path=db_path)
    assert cc["verified"] is True
    assert cc["mean_balanced_bits_conditioned"] == 320.0

    phy = mcp_server.call_tool("symagent_fault_sidechannel", {"mode": "suite", "seed": 42}, db_path=db_path)
    assert phy["verified"] is True
    assert phy["dfa_aes128"]["verified"] is True
    assert phy["cpa_aes128"]["bytes_recovered"] == 16

    qe = mcp_server.call_tool("symagent_quantum_eval", {"mode": "grover", "cipher": "saturnin-256"}, db_path=db_path)
    assert qe["verified"] is True
    assert qe["nist_pq_category"] == 5


def test_phase14_cli_subcommands_json(capsys):
    for argv in (
        ["wide-trail", "--slug", "led", "--rounds", "4", "--json"],
        ["cond-cube", "ascon", "--rounds", "3", "--cube-dim", "4", "--json"],
        ["dfa-cpa", "--mode", "dfa", "--seed", "42", "--json"],
        ["quantum-eval", "--mode", "collision", "--digest-bits", "256", "--json"],
    ):
        rc = cli.main(argv)
        assert rc == 0
        out = capsys.readouterr().out
        payload = json.loads(out)
        assert payload["verified"] is True


def test_phase14_web_workbench_and_attack_rounds(tmp_path):
    db_path, conn, _ = _make_db(tmp_path)
    cat = web_console.get_workbench_catalog(conn)
    assert len(cat["ciphers"]) >= 145
    assert len(cat["spn_ciphers"]) >= 19
    assert len(cat["dag_presets"]) >= 27
    assert len(cat["sboxes_8bit"]) >= 21
    assert len(cat["diffusion_layers"]) >= 11
    assert len(cat["quantum_profiles"]) >= 13
    conn.close()

    app = create_app(db_path=db_path)
    client = app.test_client()

    # /workbench renders new cards
    r_wb = client.get("/workbench")
    assert r_wb.status_code == 200
    body = r_wb.get_data(as_text=True)
    assert "btn-wt" in body and "btn-cc" in body and "btn-phy" in body and "btn-qe" in body

    # /attack-rounds & JSON API serve all 145 ciphers
    r_ar = client.get("/api/attack-rounds.json")
    assert r_ar.status_code == 200
    ar_data = r_ar.get_json()
    assert ar_data["count"] >= 145

    # Run all 4 new workbench actions
    for action, params in (
        ("wide_trail", {"slug": "aes", "rounds": 4}),
        ("conditional_cube", {"cipher": "ascon", "rounds": 3, "cube_dim": 4}),
        ("physical_suite", {"mode": "sifa"}),
        ("quantum_eval", {"mode": "portfolio"}),
    ):
        resp = client.post("/api/workbench/run", json={"action": action, "params": params})
        assert resp.status_code == 200
        js = resp.get_json()
        assert js["ok"] is True, (action, js)


def test_phase14_copilot_and_agent_31_primitives(tmp_path):
    db_path, conn, _ = _make_db(tmp_path)
    # Check 31 primitives in schema
    prim_schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    enum_vals = prim_schema["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert len(enum_vals) >= 31
    for p in ("wide_trail_audit", "conditional_cube_analyze", "physical_fault_suite", "quantum_maxdepth_eval"):
        assert p in enum_vals

    # Execute Copilot offline on Wave 2 natural-language requests
    res1 = copilot.execute_copilot_request(
        conn,
        "验证 AES 扩散层 MDS 与 4 轮宽轨迹下界，并实测 AES-128 故障注入 DFA 和 CPA 恢复",
        mode="local",
    )
    assert res1["status"] == "completed"
    assert "wide_trail" in res1["understanding"]["intents"]
    assert "physical_dfa_cpa" in res1["understanding"]["intents"]

    res2 = copilot.execute_copilot_request(
        conn,
        "运行 Ascon 3 轮条件立方次数坍缩并评估 Saturnin-256 的后量子 MAXDEPTH 资源",
        mode="local",
    )
    assert res2["status"] == "completed"
    assert "conditional_cube" in res2["understanding"]["intents"]
    assert "quantum" in res2["understanding"]["intents"]
    assert "saturnin" in res2["understanding"]["ciphers"]
    conn.close()
