"""Comprehensive tests for Multi-Format Model Exporter (CNF/SMT2/LP/MiniZinc),
AlphaEvolve Evolutionary Distinguisher, Hybrid Semantic+FTS5 Search, Web
/capabilities Dashboard, and 4 new ciphers (Poly1305, QARMA-64, Serpent, LowMC).
"""

from symagent import db_audit, health, kb, semantic_search
from symagent.agent import tools
from symagent.analysis import evolve_distinguisher as ev, frontier_ciphers as fc, model_exporter as me
from symagent.ciphers import create_cipher
from symagent.db import init_db
from symagent.web.app import create_app


def test_formal_model_exporter_pysat_and_z3():
    for preset in ("present", "speck32", "lblock-feistel"):
        res = me.export_all_formats(preset, rounds=2, verify_live=True, include_content=False)
        assert res["verified"] is True, f"export failed for {preset}: {res}"
        assert res["exports"]["dimacs_cnf"]["pysat_sat"] is True
        assert res["exports"]["smt_lib2"]["z3_sat"] is True
        assert res["exports"]["cplex_lp"]["verified"] is True
        assert res["exports"]["minizinc"]["verified"] is True


def test_evolutionary_distinguisher_with_heldout_gate():
    r_sp = ev.evolve_differential_linear("speck32", rounds=3, population_size=10, generations=3, eval_samples=256, heldout_samples=1024, seed=42)
    assert r_sp["verified"] is True
    assert r_sp["heldout_z_score"] >= 5.0
    assert r_sp["sign_consistent"] is True

    r_sip = ev.evolve_differential_linear("siphash", rounds=2, population_size=10, generations=3, eval_samples=256, heldout_samples=1024, seed=42)
    assert r_sip["verified"] is True
    assert r_sip["heldout_z_score"] >= 5.0


def test_four_new_direction_ciphers_and_analyzers():
    # Poly1305 RFC 8439 Sec 2.5.2 + one-time key reuse universal forgery
    p = create_cipher("poly1305", "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert p.digest_hex("43727970746f6772617068696320466f72756d2052657365617263682047726f7570") == "a8061dc1305136c6c22b8baf0c0127a9"
    pf = fc.analyze_poly1305_nonce_reuse(seed=42)
    assert pf["verified"] is True and pf["universal_forgery_verified"] is True

    # QARMA-64 official r=5, 6, 7 KATs + reflection decryption
    for var, exp in [("QARMA-64-5", "3ee99a6c82af0c38"), ("QARMA-64-6", "9f5c41ec525603c9"), ("QARMA-64-7", "bcaf6c89de930765")]:
        q = create_cipher("qarma64", "84be85ce9804e94bec2802d4e0a488e9", var, nonce_hex="477d469dec0b8762")
        assert q.encrypt_hex("fb623599da6e8127") == exp
        assert q.decrypt_hex(exp) == "fb623599da6e8127"
    assert fc.analyze_qarma64_audit()["verified"] is True

    # Serpent-128 official NESSIE Set 1 Vector 0 + all-8 S-box sboxU audit
    s = create_cipher("serpent", "80000000000000000000000000000000")
    assert s.encrypt_hex("00" * 16) == "264e5481eff42a4606abda06c0bfda3d"
    assert s.decrypt_hex("264e5481eff42a4606abda06c0bfda3d") == "00" * 16
    sa_res = fc.analyze_serpent_sboxes()
    assert sa_res["verified"] is True and sa_res["all_8_sboxes_optimal_4bit"] is True

    # LowMC-128 reversible + 2r 5-bit cube 128-bit zero-sum balance
    lm = create_cipher("lowmc", "00" * 16)
    pt = "00112233445566778899aabbccddeeff"
    assert lm.decrypt_hex(lm.encrypt_hex(pt)) == pt
    lm_res = fc.analyze_lowmc_algebraic(rounds=2)
    assert lm_res["verified"] is True and lm_res["all_128_output_bits_balanced"] is True


def test_semantic_search_capabilities_web_tools_and_51_cipher_kb(tmp_path):
    db_path = tmp_path / "nextwave51.sqlite3"
    conn = init_db(db_path)
    stats = kb.ingest_all(conn)
    assert stats["ciphers"] >= 51
    assert stats["standards"] >= 56
    assert stats["papers"] >= 421
    assert stats["method_cards"] >= 37
    assert stats["skills"] >= 219

    # Zero reference-only method cards & zero duplicate papers
    assert conn.execute("SELECT COUNT(*) FROM method_cards WHERE status='reference-only'").fetchone()[0] == 0
    audit = db_audit.audit(conn)
    assert audit["duplicates"]["papers"]["title_groups_count"] == 0
    assert audit["duplicates"]["papers"]["url_groups_count"] == 0

    ver = health.verify_vectors(conn)
    assert ver["ok"] is True and ver["passed"] >= 138

    # Bilingual hybrid semantic search
    sr_zh = semantic_search.hybrid_search(conn, "零知识证明 算术化 多项式", limit=8)
    assert sr_zh["verified"] is True and len(sr_zh["results"]) >= 3
    assert "zero-knowledge" in sr_zh["expanded_concepts"]

    sr_en = semantic_search.hybrid_search(conn, "committing AEAD nonce reuse forgery", limit=8)
    assert sr_en["verified"] is True and len(sr_en["results"]) >= 3

    # Agent tool dispatch for new tools/primitives
    ctx = tools.ToolContext(conn=conn, workspace=tmp_path)
    out_sem = tools.execute_tool("semantic_kb_search", {"query": "侧信道 故障 掩码", "limit": 5}, ctx)
    assert out_sem["ok"] is True and len(out_sem["result"]["results"]) >= 1
    for prim, cipher in [
        ("export_formal_models", "speck32"),
        ("evolve_distinguisher", "speck32"),
        ("frontier_cipher_analysis", "poly1305"),
        ("frontier_cipher_analysis", "lowmc"),
    ]:
        out = tools.execute_tool("run_advanced_primitive", {"primitive": prim, "cipher": cipher}, ctx)
        assert out["ok"] is True, f"tool dispatch failed: {prim}/{cipher} -> {out}"
    conn.close()

    # Web UI /capabilities and /api/semantic-search
    app = create_app(db_path)
    client = app.test_client()
    r1 = client.get("/capabilities")
    assert r1.status_code == 200
    assert "qarma64" in r1.get_data(as_text=True)

    r2 = client.get("/api/semantic-search?q=committing+AEAD")
    assert r2.status_code == 200
    assert len(r2.get_json()["results"]) >= 1
