"""Phase 11 unit & integration tests for Wide-Trail/MDS, Conditional Cube, Physical DFA/CPA/SIFA, and Quantum Resource Analyzers."""

from __future__ import annotations

from symagent.analysis import conditional_cube, fault_sidechannel, quantum_analyzer, wide_trail


def test_wide_trail_exact_branch_number_mds_and_4r_cpsat():
    # Core MDS & involutive checks
    aes = wide_trail.analyze_diffusion_matrix("aes")
    assert aes["differential_branch_number"] == 5
    assert aes["is_mds"] is True
    assert aes["verified"] is True

    khazad = wide_trail.analyze_diffusion_matrix("khazad")
    assert khazad["differential_branch_number"] == 9
    assert khazad["is_mds"] is True
    assert khazad["is_involutive"] is True
    assert khazad["verified"] is True

    aria = wide_trail.analyze_diffusion_matrix("aria")
    assert aria["differential_branch_number"] == 8
    assert aria["is_involutive"] is True
    assert aria["verified"] is True

    # 4-round CP-SAT Wide-Trail theorem proofs
    for slug, expected in [("aes", 25), ("led", 25), ("midori", 16), ("skinny", 4), ("photon", 49), ("groestl", 81)]:
        wt = wide_trail.prove_wide_trail_active_bound(slug, rounds=4, timeout=8.0)
        assert wt["verified"] is True
        assert wt["min_active_sboxes"] == expected


def test_conditional_cube_ascon_and_trivium():
    # 3-round Ascon dim=4: 100% conditioned 320/320 zero-sum vs 0% plain
    c3 = conditional_cube.analyze_ascon_conditional_cube(rounds=3, cube_dim=4, keys=4, seed=42)
    assert c3["verified"] is True
    assert c3["conditioned_result"]["fully_zero_sum_keys"] == 4
    assert c3["unconditioned_control"]["fully_zero_sum_keys"] == 0

    # 4-round Ascon dim=5: >100-bit algebraic collapse under diagonal conditioning
    c4 = conditional_cube.analyze_ascon_conditional_cube(rounds=4, cube_dim=5, keys=4, seed=42)
    assert c4["verified"] is True
    assert c4["mean_balanced_bits_conditioned"] > c4["mean_balanced_bits_plain"] + 80.0

    # Trivium reduced-round cube superpoly + BLR test
    tr = conditional_cube.analyze_trivium_cube_superpoly(init_rounds=288, cube_dim=4, blr_trials=8, seed=42)
    assert tr["verified"] is True
    assert tr["superpoly_is_linear_or_const"] is True


def test_physical_fault_dfa_cpa_sifa_suite():
    suite = fault_sidechannel.run_physical_cryptanalysis_suite(seed=42)
    assert suite["verified"] is True
    # Piret-Quisquater AES-128 DFA exact full 128-bit master key recovery
    assert suite["dfa_aes128"]["master_key_recovered_exact"] is True
    assert suite["dfa_aes128"]["remaining_candidates_per_column"] == [1, 1, 1, 1]
    # AES-128 Hamming-Weight CPA recovers all 16/16 key bytes under noise
    assert suite["cpa_aes128"]["bytes_recovered"] == 16
    assert suite["cpa_aes128"]["mean_best_correlation"] > suite["cpa_aes128"]["mean_second_correlation"]
    # SIFA recovers exact key byte via SEI from ineffective faults
    assert suite["sifa_aes_byte"]["verified"] is True
    assert suite["sifa_aes_byte"]["best_sei"] > suite["sifa_aes_byte"]["second_best_sei"] * 2.0


def test_quantum_grover_maxdepth_collision_and_simon():
    port = quantum_analyzer.audit_quantum_portfolio()
    assert port["verified"] is True
    assert port["grover_count"] >= 13

    aes128 = quantum_analyzer.evaluate_grover_maxdepth("aes-128")
    assert aes128["nist_pq_category"] == 1
    assert len(aes128["maxdepth_tradeoffs"]) == 3
    # Stricter MAXDEPTH (2^40) must increase total T-gates over looser MAXDEPTH (2^96)
    t40 = aes128["maxdepth_tradeoffs"][0]["total_t_gates_log2"]
    t96 = aes128["maxdepth_tradeoffs"][2]["total_t_gates_log2"]
    assert t40 > t96

    col256 = quantum_analyzer.evaluate_quantum_collision(256)
    assert col256["quantum_bht_1998"]["time_log2"] < col256["quantum_cns_2017"]["time_log2"] < col256["classical_birthday_rho"]["time_log2"]

    fx = quantum_analyzer.evaluate_simon_and_gms("fx", block_bits=128, key_bits=128)
    assert fx["broken_in_q2"] is True
    assert fx["quantum_queries_log2"] < 80.0
