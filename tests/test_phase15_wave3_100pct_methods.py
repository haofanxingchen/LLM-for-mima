"""Phase 15 regression tests for Wave-3 engines achieving 56/56 (100%) implemented method cards:
  - hash_collision_engine.py (MD4 modular diff + multi-step mod, SHA-256 neutral bits,
    Kelsey-Schneier expandable second-preimage, Kelsey-Kohno diamond herding)
  - neural_distinguisher.py (Gohr CRYPTO 2019 pure-Python MLP + fresh-key test + negative control + 6r key recovery)
  - algebraic_stream_ao.py (Courtois-Meier Boolean AI + linearized LFSR recovery + AO/ZK CICO Cantor-Zassenhaus & FreeLunch/Macaulay)
"""

from __future__ import annotations

from symagent.analysis import (
    algebraic_stream_ao,
    hash_collision_engine,
    neural_distinguisher,
)


def test_hash_collision_multistep_and_herding_suite():
    res = hash_collision_engine.run_hash_collision_suite(seed=42)
    assert res["verified"] is True

    md4 = res["md4_modular_multistep"]
    assert md4["verified"] is True
    assert md4["md4_kat_verified"] is True
    assert md4["single_step_r1_16cond_pass"] == "128/128"
    assert md4["multi_step_r2_step16_pass"] == "128/128"
    assert md4["multi_step_r1_steps1_to_15_preserved"] == "128/128"

    nb = res["sha256_neutral_bits"]
    assert nb["verified"] is True
    assert nb["neutral_bits_available"] == 192
    assert nb["step0_target_a_exact_hit"] is True

    ks = res["expandable_second_preimage"]
    assert ks["verified"] is True
    assert ks["length_preserved"] is True
    assert ks["messages_distinct"] is True
    assert ks["original_digest_hex"] == ks["second_preimage_digest_hex"]

    kk = res["diamond_herding"]
    assert kk["verified"] is True
    assert kk["diamond_leaves"] == 16
    assert kk["committed_digest_hex"] == kk["herded_digest_hex"]


def test_gohr_pure_python_neural_distinguisher_and_key_recovery():
    res = neural_distinguisher.train_and_evaluate_neural_distinguisher(
        "speck32",
        rounds=5,
        train_samples=1200,
        test_samples=800,
        hidden_dim=16,
        epochs=12,
        seed=42,
    )
    assert res["verified"] is True
    assert res["heldout_fresh_key_test"]["accuracy"] >= 0.70
    assert res["heldout_fresh_key_test"]["z_score"] >= 10.0
    assert res["high_round_negative_control"]["clean_random"] is True
    assert res["neural_key_recovery"]["key_recovered_rank1"] is True


def test_algebraic_stream_courtois_meier_and_ao_cico():
    cm = algebraic_stream_ao.run_courtois_meier_algebraic_attack(lfsr_len=16, seed=42)
    assert cm["verified"] is True
    assert cm["geffe_combiner_ai_profile"]["algebraic_immunity"] == 2
    assert cm["geffe_combiner_ai_profile"]["verified"] is True
    assert cm["secret_state_hex"] == cm["recovered_state_hex"]
    # Also verify exact AI=1 detection on cubic monomial x0*x1*x2 (annihilated by 1+x0)
    ai_and3 = algebraic_stream_ao.analyze_boolean_algebraic_immunity(
        [1 if x == 7 else 0 for x in range(8)], name="cubic-and3"
    )
    assert ai_and3["algebraic_immunity"] == 1
    assert ai_and3["verified"] is True

    ao = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
    assert ao["verified"] is True
    assert ao["live_small_field_cico"]["verified"] is True
    assert ao["live_small_field_cico"]["all_roots_forward_verified"] is True
    assert len(ao["ao_security_matrix"]) == 7
    assert all(r["meets_128bit_security"] for r in ao["ao_security_matrix"])


def test_phase15_100pct_method_cards_and_fullstack_integration(tmp_path, capsys):
    import json
    from symagent import cli, copilot, kb, mcp_server, teacher_audit, web_console
    from symagent.agent import tools as agent_tools
    from symagent.db import init_db
    from symagent.web.app import create_app

    db_path = tmp_path / "phase15.sqlite3"
    conn = init_db(db_path)
    st = kb.ingest_all(conn)
    assert st["method_cards"] >= 56
    assert st["code_templates"] >= 85

    # 100.0% of all 56 method cards are now implemented!
    ta = teacher_audit.build(conn)
    m_status = ta["literature"]["method_status"]
    assert m_status.get("implemented", 0) == st["method_cards"]
    assert m_status.get("partial", 0) == 0
    assert m_status.get("planned", 0) == 0

    # MCP Server 2.2 exposes >= 26 tools
    resp = mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, db_path=db_path)
    names = {t["name"] for t in resp["result"]["tools"]}
    assert len(names) >= 26
    assert {"symagent_hash_collision", "symagent_neural_distinguisher", "symagent_algebraic_ao"}.issubset(names)

    assert mcp_server.call_tool("symagent_hash_collision", {"mode": "diamond_herding"}, db_path=db_path)["verified"] is True
    assert mcp_server.call_tool("symagent_algebraic_ao", {"mode": "both"}, db_path=db_path)["verified"] is True

    # Agent tools expose >= 34 primitives
    prim_schema = next(t for t in agent_tools.TOOL_SCHEMAS if t["function"]["name"] == "run_advanced_primitive")
    assert len(prim_schema["function"]["parameters"]["properties"]["primitive"]["enum"]) >= 34

    # CLI subcommands
    for argv in (
        ["hash-collision", "--mode", "md4_multistep", "--json"],
        ["alg-ao", "--mode", "ao_cico", "--json"],
    ):
        assert cli.main(argv) == 0
        assert json.loads(capsys.readouterr().out)["verified"] is True

    # Web Workbench & Copilot
    app = create_app(db_path=db_path)
    client = app.test_client()
    r = client.post("/api/workbench/run", json={"action": "hash_collision", "params": {"mode": "expandable_preimage"}})
    assert r.status_code == 200 and r.get_json()["ok"] is True
    r2 = client.post("/api/workbench/run", json={"action": "algebraic_ao", "params": {"mode": "courtois_meier"}})
    assert r2.status_code == 200 and r2.get_json()["ok"] is True

    c_res = copilot.execute_copilot_request(conn, "运行 MD4 多步消息修改、钻石放牧和 Courtois-Meier 代数免疫度 LFSR 恢复", mode="local")
    assert c_res["status"] == "completed"
    conn.close()
