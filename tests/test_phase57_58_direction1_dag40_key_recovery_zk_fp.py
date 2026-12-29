"""Phase 57–58 (Direction 1) tests:
- 40 CipherDAG presets (20 SPN + 20 ARX/AND-RX/Sponge/GFN/Feistel)
- Engine #49 / MCP #41 Automated Key-Recovery Stitching & Complexity Verification (/key-recovery-lab)
- Engine #50 / MCP #42 ZK/FHE Prime-Field Algebraic Degree, CICO & Gröbner Solver (/zk-algebraic-lab)
"""
from __future__ import annotations

from symagent import mcp_server, web_console
from symagent.agent.tools import TOOL_SCHEMAS
from symagent.analysis import cipher_ir, key_recovery_stitcher, zk_algebraic_solver
from symagent.web.app import create_app


def test_40_cipher_dag_presets():
    presets = cipher_ir.list_preset_dags()
    assert len(presets) >= 40
    assert len(web_console.DAG_PRESETS) >= 40
    for name in ("speck64", "chaskey", "lea", "cham64", "hight", "chacha-qr", "sipround-32", "ascon-slice", "xoodoo-slice", "warp-gfn", "piccolo-gfn", "mibs-feistel"):
        dag = cipher_ir.build_preset_dag(name, rounds=1)
        assert dag.summary()["nodes"] >= 7
        res = dag.search_differential(timeout=5.0)
        assert res["verified"] is True


def test_engine49_key_recovery_stitcher_and_mcp41():
    single = key_recovery_stitcher.stitch_spn_key_recovery("present", dist_rounds=3, r_in=1, r_out=1, empirical_trials=32)
    assert single["verified"] is True
    assert single["empirical_envelope_check"]["verified"] is True
    assert single["complexity"]["valid_attack"] is True

    # Anti-overclaim boundary rejection test
    bad = key_recovery_stitcher.stitch_spn_key_recovery(
        "present", dist_rounds=15, r_in=1, r_out=1, dist_prob_log2=-66.0,
        delta_in=0xF, delta_out=0xF, empirical_trials=16,
    )
    assert bad["complexity"]["valid_attack"] is False
    assert any("data_exceeds_codebook" in r for r in bad["complexity"]["rejection_reasons"])

    # MCP #41 & Agent Tool #49
    assert len(mcp_server.MCP_TOOLS) >= 42
    mcp_res = mcp_server.call_tool("symagent_key_recovery_stitcher", {"cipher": "gift", "dist_rounds": 3, "r_in": 1, "r_out": 1})
    assert mcp_res["verified"] is True and mcp_res["complexity"]["valid_attack"] is True

    adv = next(s for s in TOOL_SCHEMAS if s["function"]["name"] == "run_advanced_primitive")
    enum_vals = adv["function"]["parameters"]["properties"]["primitive"]["enum"]
    assert "key_recovery_stitcher" in enum_vals and "zk_algebraic_solver" in enum_vals
    assert len(enum_vals) >= 50


def test_engine50_zk_algebraic_solver_and_web_routes():
    zk = zk_algebraic_solver.run_zk_algebraic_solver("all")
    assert zk["all_verified"] is True
    assert zk["labs_verified"] == 4
    assert zk["labs"]["live_small_field_cico_solver"]["all_cico_roots_verified"] is True
    assert zk["labs"]["groebner_macaulay_hilbert_complexity"]["exact_macaulay_identity_verified"] is True

    mcp_zk = mcp_server.call_tool("symagent_zk_algebraic_solver", {"mode": "live_cico"})
    assert mcp_zk["all_verified"] is True

    app = create_app()
    client = app.test_client()
    for route in ("/key-recovery-lab", "/api/key-recovery-lab.json", "/api/key-recovery/stitch.json?cipher=present&dist_rounds=2&r_in=1&r_out=1", "/zk-algebraic-lab", "/api/zk-algebraic-lab.json"):
        resp = client.get(route)
        assert resp.status_code == 200, f"{route} returned {resp.status_code}"
