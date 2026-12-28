"""Phase 20 tests: ARX-DL Lipmaa-Moriai/Wallen engine, Feistel 5r proof, 28th MCP tool, & /tweakey-explorer."""

from __future__ import annotations

from symagent import mcp_server, web_console
from symagent.analysis import arx_dl_analyzer
from symagent.db import init_db
from symagent.web.app import create_app


def test_lipmaa_moriai_wallen_and_arx_dl_suite():
    lmw = arx_dl_analyzer.verify_lipmaa_moriai_and_wallen(n_bits=5, samples=40, seed=2026)
    assert lmw["verified"] is True
    assert lmw["xdp_exact_matches"] == "40/40"
    assert lmw["lac_exact_matches"] == "40/40"

    # Spot-check famous exact modular addition cases
    poss, log2p = arx_dl_analyzer.xdp_add(0x8000, 0x8000, 0x0000, 16)
    assert poss is True and log2p == 0.0  # MSB-only diff always cancels with prob 1!
    poss_bad, _ = arx_dl_analyzer.xdp_add(0x0001, 0x0000, 0x0000, 16)
    assert poss_bad is False  # LSB parity violation => prob 0!

    nz, corr = arx_dl_analyzer.lac_add(0x0001, 0x0001, 0x0001, 16)
    assert nz is True and abs(corr - 1.0) < 1e-12  # LSB addition is linear XOR => corr = 1.0!

    # Complete 8-cipher ARX DL sweep + 5r bijective Feistel exhaustive 65536-pair proof
    full = arx_dl_analyzer.audit_all_arx_dl(samples=1024, seed=2026)
    assert full["arx_dl_count"] == 8
    assert full["feistel_mitm"]["exhaustive_5r_contradiction_hits"] == 0
    assert full["all_verified"] is True


def test_arx_dl_mcp_workbench_and_tweakey_explorer_ui(tmp_path):
    db_p = tmp_path / "p20.sqlite3"
    conn = init_db(db_p)
    assert len(mcp_server.MCP_TOOLS) >= 28
    assert any(t["name"] == "symagent_arx_dl" for t in mcp_server.MCP_TOOLS)

    res_mcp = mcp_server.call_tool("symagent_arx_dl", {"cipher": "speck32", "rounds": 4, "samples": 1024}, db_path=db_p)
    assert res_mcp["verified"] is True
    assert res_mcp["confirmed_biased_bits"] >= 1

    res_wc = web_console.run_workbench_action(conn, "arx_dl", {"cipher": "simon32", "rounds": 5, "samples": 1024})
    assert res_wc["ok"] is True
    conn.close()

    app = create_app(db_path=db_p)
    client = app.test_client()
    r_html = client.get("/tweakey-explorer?rounds=4")
    assert r_html.status_code == 200
    body = r_html.get_data(as_text=True)
    assert "Deoxys-BC" in body and "SKINNY" in body and "Joltik-BC" in body

    r_json = client.get("/api/tweakey-explorer.json?rounds=4")
    assert r_json.status_code == 200
    data = r_json.get_json()
    assert data["count"] == 9
    assert data["all_verified"] is True
