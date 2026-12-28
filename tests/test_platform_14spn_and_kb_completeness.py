"""Regression tests for 14-SPN solver expansion, 100% KB attack-field completeness,
enriched standards & method cards, 13-tool MCP server, and dynamic Web UI.
"""
from __future__ import annotations

import json

from symagent import kb, mcp_server, platform_audit, teacher_audit, web_console
from symagent.analysis import (
    boomerang,
    differential_linear,
    division,
    impossible,
    key_recovery,
    model_exporter,
    registry,
    spn_ciphers,
    zero_correlation,
)
from symagent.db import init_db
from symagent.web.app import create_app


def test_14_unified_spn_solvers_and_model_export():
    new7 = ("mantis", "qarma64", "craft", "noekeon", "serpent", "gift-cofb", "photon")
    assert len(spn_ciphers.ALL_SPN_SPECS) >= 14
    for slug in new7:
        assert slug in spn_ciphers.ALL_SPN_SPECS
        spec = spn_ciphers.ALL_SPN_SPECS[slug]
        # Cached O(n) linear layer and invertibility
        assert len(spec.linear_rows) == spec.block_bits
        assert len(spec.linear_inverse_transpose_rows) == spec.block_bits

    # Live CP-SAT differential, linear, impossible, zero-correlation, division,
    # boomerang, differential-linear, key-recovery, and 4-format formal export
    for slug in ("mantis", "qarma64", "craft", "gift-cofb"):
        d = spn_ciphers.search(slug, 2, timeout=8.0, workers=4)
        l = spn_ciphers.search_linear(slug, 2, timeout=8.0, workers=4)
        assert d.verified is True
        assert l.verified is True
        imp = impossible.check_for(slug, 1, 1, 1, timeout=3.0, workers=4)
        assert imp.status == "impossible"
        zc = zero_correlation.check_for(slug, 1, 1, 1, timeout=3.0, workers=4)
        assert zc.status == "zero_correlation"
        dp = division.search_for(
            slug, 1, list(range(spn_ciphers.ALL_SPN_SPECS[slug].block_bits - 1)),
            timeout=2.0, workers=4, bits=[0],
        )
        assert dp.status == "optimal"
        bm = boomerang.plan_for(slug, 1, 1, timeout=5.0, workers=4)
        assert bm.as_dict()["quartets_log2"] is not None
        dl = differential_linear.plan_for(slug, 1, 1, timeout=5.0, workers=4)
        assert dl.as_dict()["verified"] is True
        kr = key_recovery.plan_from_search(slug, 1, key_bits=128, recovery_rounds=1, timeout=5.0, workers=4)
        assert kr.verdict == "better_than_bruteforce"
        exp = model_exporter.export_all_formats(slug, rounds=1, verify_live=True)
        assert exp["verified"] is True

    # Registry dispatch on 128-bit & 144-bit SPNs
    assert registry.run_search("noekeon", "differential", 1, timeout=8.0, workers=4)["verified"] is True
    assert registry.run_search("serpent", "linear", 1, timeout=8.0, workers=4)["verified"] is True
    assert registry.run_search("photon", "impossible-differential", 1, input_diff=1, output_diff=1, timeout=5.0, workers=4)["impossible"] is True


def test_kb_100pct_attack_fields_standards_and_method_cards(tmp_path):
    conn = init_db(tmp_path / "kb_full.sqlite3")
    st = kb.ingest_all(conn)
    assert st["ciphers"] >= 100
    assert st["papers"] >= 534
    assert st["standards"] >= 68
    assert st["method_cards"] >= 45

    ta = teacher_audit.build(conn)
    atk = ta["attacks"]["fields"]
    assert ta["summary"]["spec_complete"] == ta["summary"]["ciphers"]
    assert ta["summary"]["spec_partial"] == 0
    assert atk["distinguisher_relevant_filled"] == atk["distinguisher_expected"]
    assert atk["balanced_relevant_filled"] == atk["balanced_expected"]
    assert atk["with_access_model"] == atk["total"]
    assert atk["with_source"] == atk["total"]
    assert ta["literature"]["method_status"].get("implemented", 0) >= 26

    pa = platform_audit.build(conn)
    assert pa["attack_consistency"]["issues"] == []
    assert pa["family_cover"]["differential"] >= 51
    assert pa["family_cover"]["linear"] >= 23
    assert pa["family_cover"]["integral"] >= 17
    assert pa["family_cover"]["impossible-differential"] >= 14
    assert pa["family_cover"]["boomerang-rectangle"] >= 14
    assert pa["family_cover"]["differential-linear"] >= 15
    assert pa["family_cover"]["key-recovery"] >= 14
    conn.close()


def test_mcp_new_tools_and_dynamic_web_ui(tmp_path):
    db_path = tmp_path / "mcp_web.sqlite3"
    conn = init_db(db_path)
    kb.ingest_all(conn)
    conn.close()

    # 1. MCP tool list & 3 new tools
    list_resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert len(names) >= 13
    assert {"symagent_export_model", "symagent_paper_graph", "symagent_spn_suite"}.issubset(names)

    spn_list = mcp_server.call_tool("symagent_spn_suite", {}, db_path=db_path)
    assert spn_list["count"] >= 14

    spn_run = mcp_server.call_tool("symagent_spn_suite", {"cipher": "mantis", "method": "differential", "rounds": 2, "timeout": 8.0}, db_path=db_path)
    assert spn_run["verified"] is True

    exp_res = mcp_server.call_tool("symagent_export_model", {"preset": "mantis", "rounds": 1, "verify_live": True}, db_path=db_path)
    assert exp_res["verified"] is True

    kg_res = mcp_server.call_tool("symagent_paper_graph", {"cipher": "mantis"}, db_path=db_path)
    assert kg_res["matched_count"] >= 2

    # 2. Workbench catalog exposes all 17 DAG presets & 20 S-boxes
    conn2 = init_db(db_path)
    cat = web_console.get_workbench_catalog(conn2)
    assert len(cat["dag_presets"]) >= 17
    assert len(cat["sboxes"]) >= 20
    conn2.close()

    # 3. Dynamic Web UI routes render current live counts (no stale 76/498/89/240 legends)
    conn3 = init_db(db_path)
    st = kb.stats(conn3)
    conn3.close()
    assert st["papers"] >= 602
    assert st["ciphers"] >= 130

    app = create_app(db_path)
    client = app.test_client()
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    html_idx = r_idx.get_data(as_text=True)
    assert str(st["papers"]) in html_idx
    assert "76 个自动调用工具" not in html_idx

    r_g = client.get("/graph")
    assert r_g.status_code == 200
    html_g = r_g.get_data(as_text=True)
    assert f"论文 ({st['papers']})" in html_g
    assert f"算法 ({st['ciphers']})" in html_g
    assert "论文 (498)" not in html_g

    r_m = client.get("/missions")
    assert r_m.status_code == 200
    html_m = r_m.get_data(as_text=True)
    assert f"{st['ciphers']} 个已核验算法" in html_m
    assert "76 个已核验算法" not in html_m
