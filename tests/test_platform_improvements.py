from __future__ import annotations

import sqlite3
from pathlib import Path

from symagent import db, kb, living_memory, roles, team
from symagent.agent.tools import ToolContext, execute_tool
from symagent.analysis import boomerang, differential_linear, division, impossible, key_recovery, registry, spn, spn_ciphers
from symagent.ciphers import present as present_cipher


def _test_conn(tmp_path: Path) -> sqlite3.Connection:
    return db.init_db(tmp_path / "test.sqlite3")


def test_sbox_bct_dlct_degree_and_profile():
    prof = spn.sbox_profile(present_cipher.SBOX, include_tables=True)
    assert prof["bits"] == 4
    assert prof["differential_uniformity"] == 4
    assert prof["algebraic_degree"] == 3
    assert prof["boomerang_uniformity"] == 16
    assert prof["dlct_max_abs"] == 8
    assert any(abs(prof["dlct"][a][b]) == 8 for a in range(1, 16) for b in range(1, 16))
    assert prof["is_involution"] is False
    assert len(prof["bct"]) == 16
    assert len(prof["dlct"]) == 16
    # BCT[0][b] == 16 and BCT[a][0] == 16 for any permutation
    assert all(prof["bct"][0][b] == 16 and prof["bct"][b][0] == 16 for b in range(16))
    # DLCT[0][b] == 8 and DLCT[a][0] == 8 for any 4-bit permutation
    assert all(prof["dlct"][0][b] == 8 and prof["dlct"][b][0] == 8 for b in range(16))


def test_prince_spn_differential_and_linear():
    d = registry.run_search("prince", "differential", rounds=2, timeout=15.0)
    assert d["verified"] is True
    assert d["rounds"] == 2
    assert d["active_sboxes"] >= 1

    lin = registry.run_search("prince", "linear", rounds=2, timeout=15.0)
    assert lin["verified"] is True
    assert lin["rounds"] == 2
    assert lin["active_sboxes"] >= 1


def test_division_property_generalized_gf2_linear():
    # SKINNY-64 uses a GF(2) linear_fn (ShiftRows + MixColumns), not a bit permutation.
    res = division.search_for("skinny", 1, active_bits=list(range(4)), bits=[0, 1, 2, 3, 4, 5], timeout=10.0)
    assert res.status == "optimal"
    assert res.checked_bits == 6
    # 1 round with only 1 active nibble (4 bits) cannot reach all output bits with degree 4
    assert len(res.balanced_bits) >= 1


def test_bct_sandwich_boomerang_and_dlct_differential_linear():
    boom = boomerang.plan_for("present", upper_rounds=1, lower_rounds=1, middle_rounds=1, timeout=15.0)
    assert boom.verified is True
    assert boom.total_rounds == 3
    assert boom.verification.get("joint_cpsat") is True
    assert "bct_switch" in boom.verification
    assert boom.verification["bct_switch"]["ok"] is True

    dl = differential_linear.plan_for("prince", differential_rounds=1, linear_rounds=1, middle_rounds=1, timeout=15.0)
    assert dl.verified is True
    assert dl.total_rounds == 3
    assert dl.verification.get("joint_cpsat") is True
    assert "dlct_switch" in dl.verification
    assert dl.verification["dlct_switch"]["ok"] is True


def test_newly_integrated_solvers():
    aes_div = registry.run_search("aes", "integral", rounds=4, timeout=15.0)
    assert aes_div["verified"] is True
    assert aes_div["r4_full_1diag_balanced_bytes"] == "16/16"

    simon_lin = registry.run_search("simon", "linear", rounds=2, timeout=15.0)
    assert simon_lin["verified"] is True

    alz = registry.run_search("alzette", "differential", rounds=2, timeout=10.0)
    assert alz["verified"] is True

    chacha = registry.run_search("chacha20", "differential", rounds=1, timeout=10.0)
    assert chacha["verified"] is True

    gimli = registry.run_search("gimli", "differential", rounds=1, timeout=15.0)
    assert gimli["verified"] is True


def test_paper_skills_search_and_isolation(tmp_path: Path):
    from symagent import skills as skills_lib

    all_skills = skills_lib.list_skills()
    assert len(all_skills) >= 120
    # Role auto-injection must NOT stuff 100+ paper skills into the system prompt
    lead_skills = skills_lib.for_role("lead")
    assert len(lead_skills) <= 15

    conn = _test_conn(tmp_path)
    ctx_std = ToolContext(conn=conn, workspace=tmp_path, role="scout", isolation="standard")
    hits = execute_tool("search_skills", {"query": "bct boomerang"}, ctx_std)
    assert hits["ok"] is True
    assert any("bct" in item["name"] for item in hits["result"])

    ctx_clean = ToolContext(conn=conn, workspace=tmp_path, role="verifier", isolation="clean_room")
    # verifier doesn't have search_skills in allowlist; test direct isolation filter too
    clean_hits = skills_lib.search_skills("bct boomerang", include_papers=False)
    assert all(not item["is_paper"] for item in clean_hits)


def test_sbox_analyzer_fbct_ubct_lbct_and_cnf_milp():
    from symagent.analysis import sbox_analyzer

    rep = sbox_analyzer.full_sbox_report(present_cipher.SBOX, export_constraints="ddt")
    assert rep["boomerang_invariants"]["ok"] is True
    assert rep["boomerang_invariants"]["ubct_sums_to_bct"] is True
    assert rep["boomerang_invariants"]["lbct_sums_to_bct"] is True
    assert rep["boomerang_invariants"]["fbct_symmetric"] is True
    assert rep["constraints"]["verified"] is True
    assert rep["constraints"]["clause_count"] < rep["constraints"]["forbidden_transitions"]
    assert len(rep["constraints"]["milp_inequalities"]) == rep["constraints"]["clause_count"]

    bct_c = sbox_analyzer.export_table_constraints(present_cipher.SBOX, "bct")
    assert bct_c["verified"] is True
    assert bct_c["compression_ratio"] > 1.0


def test_autoguess_cpsat_minimal_basis_and_tool(tmp_path: Path):
    from symagent.analysis import autoguess

    # Key-bridge system: knowing k0, k1 determines k2, k3, k4, k5 via XOR + S-box bijections
    relations = [
        {"name": "ks1", "vars": ["k0", "k1", "k2"], "symmetric": True},
        {"name": "s1", "vars": ["k2", "s2"], "symmetric": True},
        {"name": "ks2", "vars": ["k1", "s2", "k3"], "symmetric": True},
        {"name": "ks3", "vars": ["k2", "k3", "k4"], "symmetric": True},
    ]
    res = autoguess.solve_guess_and_determine(relations, known=[], targets=["k0", "k1", "k2", "k3", "k4", "s2"])
    assert res["verified"] is True
    assert res["guess_count"] == 2
    assert res["status"] == "optimal"

    conn = _test_conn(tmp_path)
    ctx = ToolContext(conn=conn, workspace=tmp_path, role="theorist", isolation="standard")
    tool_res = execute_tool(
        "solve_guess_and_determine",
        {"relations": relations, "known": ["k0"], "targets": ["k4"]},
        ctx,
    )
    assert tool_res["ok"] is True
    assert tool_res["result"]["verified"] is True
    assert tool_res["result"]["guess_count"] == 1


def test_avalanche_sac_reduced_vs_full_rounds(tmp_path: Path):
    from symagent.analysis import avalanche

    r1 = avalanche.evaluate_avalanche("present", rounds=1, trials=16, max_input_bits=8, seed=7)
    assert r1["verified"] is True
    # 1 round of PRESENT only diffuses each input bit to 4 output bits (incomplete diffusion)
    assert r1["diffusion_completeness"] < 0.25

    full = avalanche.evaluate_avalanche("present", rounds=None, trials=24, max_input_bits=8, seed=7)
    assert full["verified"] is True
    assert full["diffusion_completeness"] > 0.98
    assert 0.35 < full["avalanche_mean"] < 0.65

    conn = _test_conn(tmp_path)
    ctx = ToolContext(conn=conn, workspace=tmp_path, role="experimenter", isolation="standard")
    res = execute_tool("evaluate_avalanche", {"cipher": "present", "rounds": 2, "trials": 8, "max_input_bits": 4}, ctx)
    assert res["ok"] is True
    assert res["result"]["verified"] is True


def test_stream_cube_trivium_and_grain_and_sha2():
    from symagent.analysis import sha2_diff, stream_cube

    cb_t = stream_cube.search_cube("trivium", rounds=180, cube_size=2, max_cubes=6)
    assert cb_t["verified"] is True
    cb_g = stream_cube.search_cube("grain-128", rounds=36, cube_size=2, max_cubes=6)
    assert cb_g["verified"] is True
    cb_ga = stream_cube.search_cube("grain-128aead", rounds=36, cube_size=2, max_cubes=6)
    assert cb_ga["verified"] is True

    for alg, bsz in (("sha256", 64), ("sha512", 128)):
        assert sha2_diff.verify_against_hashlib(alg)["ok"] is True
        mod = sha2_diff.single_step_message_modify(alg, b"\x00" * bsz, 3, 0x12345678)
        assert mod["verified"] is True
        diff = sha2_diff.sample_diff(alg, steps=4, samples=16)
        assert diff["verified"] is True


def test_zero_correlation_and_rotational_xor_exact_bruteforce():
    from symagent.analysis import rotational_xor, zero_correlation

    # Brute-force verify O(n) RX carry-automaton on 4-bit modular addition for gamma in (0, 1, 2, 3)
    for gamma in (0, 1, 2, 3):
        for a, b, c in ((0, 0, 0), (1, 0, 1), (3, 5, 6), (0xA, 0x3, 0x9)):
            hits = 0
            for x in range(16):
                for y in range(16):
                    z = (x + y) & 0xF
                    xp = rotational_xor._rol(x, gamma, 4) ^ a
                    yp = rotational_xor._rol(y, gamma, 4) ^ b
                    zp = (xp + yp) & 0xF
                    if (zp ^ rotational_xor._rol(z, gamma, 4)) == c:
                        hits += 1
            brute = hits / 256.0
            exact = rotational_xor.rx_add_prob(a, b, c, bits=4, gamma=gamma)
            assert abs(brute - exact) < 1e-12

    rx3 = rotational_xor.evaluate_speck32_rx(rounds=3, gamma=1, samples=2048, seed=42)
    assert rx3["distinguished"] is True
    assert rx3["verified"] is True

    zc = zero_correlation.search_single_bit("present", 4, max_pairs=24, seed=0)
    assert zc["zero_correlation"] is True
    assert zc["verified"] is True


def test_cipher_dag_ir_and_ao_cico_reproducer(tmp_path: Path):
    from symagent.analysis import ao_cico, cipher_ir

    dag_s = cipher_ir.analyze_preset_dag("speck32", rounds=2)
    assert dag_s["verified"] is True
    assert dag_s["differential"]["status"] == "optimal"
    assert dag_s["differential"]["probability_log2"] == -1.0
    assert dag_s["autoguess"]["guess_count"] == 0

    cico = ao_cico.interpolate_univariate_cico(rounds_full=2, rounds_partial=1, p=257, alpha=3)
    assert cico["verified"] is True
    assert cico["interpolated_degree"] == 27
    assert len(cico["cico_roots"]) >= 1

    # Verify KB milestones: 0 missing URLs, 0 unclassified papers, >= 31 method cards, >= 174 skills
    from symagent import skills as skills_lib

    conn = _test_conn(tmp_path)
    stats = kb.ingest_all(conn)
    assert stats["method_cards"] >= 31
    assert stats["papers"] >= 375
    no_url = conn.execute("SELECT COUNT(*) FROM papers WHERE url IS NULL OR url=''").fetchone()[0]
    uncls = conn.execute("SELECT COUNT(*) FROM papers WHERE subcategory='unclassified'").fetchone()[0]
    assert no_url == 0
    assert uncls == 0
    assert len(skills_lib.list_skills()) >= 174


def test_expanded_impossible_and_key_recovery():
    kr = key_recovery.plan_from_search("prince", rounds=2, key_bits=128, recovery_rounds=1, timeout=15.0)
    assert kr.total_rounds == 3
    assert kr.active_recovery_sboxes >= 1

    imp = impossible.check_for("skinny", rounds=1, input_diff=0x1, output_diff=0x1, timeout=10.0)
    assert imp.status in ("impossible", "possible")


def test_new_agent_tools_and_role_guards(tmp_path: Path):
    conn = _test_conn(tmp_path)
    kb.ingest_all(conn)

    # Lead / theorist can analyze S-boxes and estimate attack cost
    ctx_theorist = ToolContext(conn=conn, workspace=tmp_path, role="theorist", isolation="standard")
    res = execute_tool("analyze_sbox", {"cipher": "prince"}, ctx_theorist)
    assert res["ok"] is True
    assert res["result"]["differential_uniformity"] == 4
    assert res["result"]["boomerang_uniformity"] >= 4

    cost = execute_tool(
        "estimate_attack_cost",
        {"cipher": "present", "probability_log2": -20, "key_bits": 80, "block_bits": 64, "guessed_key_bits": 8},
        ctx_theorist,
    )
    assert cost["ok"] is True
    assert cost["result"]["verdict"] == "better_than_bruteforce"

    # Scout must be blocked from running boomerang solver
    ctx_scout = ToolContext(conn=conn, workspace=tmp_path, role="scout", isolation="standard")
    denied = execute_tool("search_boomerang", {"cipher": "present", "upper_rounds": 1, "lower_rounds": 1}, ctx_scout)
    assert denied["ok"] is False
    assert "not allowed" in denied["result"]

    # Clean-room verifier cannot archive living memory
    ctx_verifier = ToolContext(conn=conn, workspace=tmp_path, role="verifier", isolation="clean_room")
    denied_arch = execute_tool("living_memory_archive", {"layer": "GRAVEYARD"}, ctx_verifier)
    assert denied_arch["ok"] is False


def test_living_memory_section_placement(tmp_path: Path):
    living_memory.ensure(tmp_path)
    living_memory.append_card("K1", "Lemma 1", "BCT(0, b) = 2^n", root=tmp_path)
    living_memory.append_card("K3", "PRESENT 5R", "2^-20 verified", status="Verified", root=tmp_path)
    living_memory.append_card("K2", "Bad trick", "retracted", status="Revoked", root=tmp_path)

    text = living_memory.read_file("SYMBOLIC_CARDS", tmp_path)
    pos_k1 = text.index("## K1")
    pos_k2 = text.index("## K2")
    pos_k3 = text.index("## K3")
    pos_rev = text.index("## Revoked")
    assert pos_k1 < text.index("Lemma 1") < pos_k2
    assert pos_k3 < text.index("PRESENT 5R") < pos_rev
    assert pos_rev < text.index("Bad trick")


def test_team_clean_room_handoff_isolation():
    run = {
        "id": 99,
        "slug": "team-test",
        "goal": "独立核查 PRESENT 4 轮差分特征",
        "state": {
            "cipher": "present",
            "method": "differential",
            "roles": ["experimenter", "verifier", "steward"],
            "steps": [
                {
                    "role": "experimenter",
                    "status": "completed",
                    "session_id": 1,
                    "summary": "SECRET_PEER_TRAIL_PROB_2^-12_DO_NOT_LEAK",
                }
            ],
        },
    }
    verifier_prompt = team._handoff_prompt(run, "verifier", 1)
    assert "SECRET_PEER_TRAIL_PROB_2^-12_DO_NOT_LEAK" not in verifier_prompt
    assert "隔离边界" in verifier_prompt

    steward_prompt = team._handoff_prompt(run, "steward", 2)
    assert "SECRET_PEER_TRAIL_PROB_2^-12_DO_NOT_LEAK" in steward_prompt
