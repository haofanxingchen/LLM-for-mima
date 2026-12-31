"""Phase 18 tests: TWEAKEY CP-SAT prover (9 ciphers), BibTeX export, and /compare UI."""

from __future__ import annotations

from pathlib import Path

from symagent import bibtex_export, kb, mcp_server, web_console
from symagent.analysis import tweakey_analyzer
from symagent.db import init_db
from symagent.web.app import create_app


def test_tweakey_known_literature_exact_bounds():
    # Deoxys-BC (Cid et al. ToSC 2017 Table 2):
    #   4r: SK=25, TK1=10, TK2=5, TK3=1
    #   5r: TK2=9, TK3=4
    d4 = tweakey_analyzer.compare_tweakey_models("deoxys", rounds=4, timeout=30.0)
    assert d4["verified"] is True
    assert d4["summary_active_sboxes"] == {"SK": 25, "TK1": 10, "TK2": 5, "TK3": 1}

    d5_tk2 = tweakey_analyzer.solve_tweakey_active_sboxes("deoxys", rounds=5, model_type="tk2", timeout=60.0)
    d5_tk3 = tweakey_analyzer.solve_tweakey_active_sboxes("deoxys", rounds=5, model_type="tk3", timeout=40.0)
    assert d5_tk2["verified"] and d5_tk2["min_active_sboxes"] == 9
    assert d5_tk3["verified"] and d5_tk3["min_active_sboxes"] == 4

    # SKINNY (Beierle et al. CRYPTO 2016 Table 6):
    #   4r: SK=8, TK1=2, TK2=0, TK3=0
    #   5r: SK=12, TK1=3, TK2=1, TK3=0
    sk4 = tweakey_analyzer.compare_tweakey_models("skinny", rounds=4, timeout=25.0)
    assert sk4["verified"] is True
    assert sk4["summary_active_sboxes"] == {"SK": 8, "TK1": 2, "TK2": 0, "TK3": 0}
    sk5 = tweakey_analyzer.compare_tweakey_models("skinny", rounds=5, timeout=25.0)
    assert sk5["verified"] is True
    assert sk5["summary_active_sboxes"] == {"SK": 12, "TK1": 3, "TK2": 1, "TK3": 0}

    # Full tweakey 4-round comparative audit
    audit = tweakey_analyzer.audit_all_tweakey_ciphers(rounds=4, timeout=30.0)
    assert audit["count"] >= 9
    assert audit["all_verified"] is True
    for item in audit["items"]:
        s = item["summary_active_sboxes"]
        if "TK1" in s:
            assert s["TK1"] <= s["SK"]
        if "TK2" in s and "TK1" in s:
            assert s["TK2"] <= s["TK1"]


def test_tweakey_mcp_and_web_console(tmp_path):
    db_p = tmp_path / "p18_mcp.sqlite3"
    conn = init_db(db_p)
    conn.close()
    assert any(t["name"] == "symagent_tweakey_analyze" for t in mcp_server.MCP_TOOLS)
    res_mcp = mcp_server.call_tool("symagent_tweakey_analyze", {"cipher": "joltik", "rounds": 4, "timeout": 30.0}, db_path=db_p)
    assert res_mcp["verified"] is True
    assert res_mcp["summary_active_sboxes"]["SK"] == 25

    res_wc = web_console.run_workbench_action(init_db(db_p), "tweakey_cpsat", {"cipher": "craft", "rounds": 4})
    assert res_wc["ok"] is True


def test_bibtex_export_and_compare_dashboard(tmp_path):
    db_p = tmp_path / "p18_web.sqlite3"
    conn = init_db(db_p)
    kb.ingest_all(conn)
    bib_str, cnt = bibtex_export.build_bibtex(conn)
    assert cnt >= 660
    assert bib_str.count("@inproceedings{") + bib_str.count("@article{") + bib_str.count("@misc{") + bib_str.count("@book{") == cnt

    bib_aes, cnt_aes = bibtex_export.build_bibtex(conn, cipher="aes")
    assert cnt_aes >= 5
    assert "@" in bib_aes
    conn.close()

    app = create_app(db_path=db_p)
    client = app.test_client()

    r_bib = client.get("/api/bibliography.bib")
    assert r_bib.status_code == 200
    assert "application/x-bibtex" in r_bib.content_type
    assert "@" in r_bib.get_data(as_text=True)

    r_cmp = client.get("/compare?c=aes&c=sm4&c=anubis&c=tip5")
    assert r_cmp.status_code == 200
    html = r_cmp.get_data(as_text=True)
    assert "Anubis" in html and "Tip5" in html and "SM4" in html

    r_cmp_json = client.get("/api/compare.json?ciphers=aes,sm4,pride")
    assert r_cmp_json.status_code == 200
    payload = r_cmp_json.get_json()
    assert payload["count"] == 3
    assert [it["slug"] for it in payload["items"]] == ["aes", "sm4", "pride"]
