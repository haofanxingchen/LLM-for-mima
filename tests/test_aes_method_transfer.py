from pathlib import Path

from symagent import capabilities, contracts, kb
from symagent.agent.tools import ToolContext, execute_tool
from symagent.analysis import aes_method_transfer as transfer
from symagent.db import init_db, query
from symagent.research import pipeline


FAST = dict(
    cube_dim8=2, cube_dim12=0, cube_dim16=0, cube_dim20=0, structured_cubes=0,
    yoyo_trials=5, subspace_samples=40,
    sat_rounds=(10,), sat_timeout=0.5, sat_partial_tests=(),
)


def test_method_transfer_lab_reports_expected_limited_round_probes():
    result = transfer.run_transfer_lab(10, seed=42, **FAST)
    assert result["status"] == "no_practical_blackbox_break"
    assert result["verified"] is True
    assert result["practical_blackbox_break"] is False
    assert result["blackbox_key_recovered"] is False
    assert result["recovered_key_hex"] is None
    probes = result["probes"]
    cube = probes["cube_attack"]
    assert cube["control_3_round_full_mix"]["all_zero"] is True
    assert cube["full_10_all_zero_cube_found"] is False
    assert len(cube["full_10_round_cubes"]) >= 2
    yoyo = probes["yoyo_game"]["rounds_tested"]
    assert yoyo["4"]["all_match"] is True
    assert yoyo["5"]["all_match"] is False
    assert yoyo["10"]["all_match"] is False
    subspace = probes["subspace_trail"]
    assert subspace["D0_to_C0_round1"] is True
    assert subspace["C0_to_M0_round1"] is True
    assert subspace["D0_to_M0_round2"] is True
    assert subspace["extends_beyond_2_rounds"] is False
    assert subspace["next_round_difference_rank"] > 32
    idi = probes["internal_differential"]
    assert idi["verified"] is True
    assert "colrot1" in idi["commuting_byte_permutations"]
    assert "colrot2" in idi["commuting_byte_permutations"]
    assert "transpose" in idi["noncommuting_natural_byte_permutations"]
    dims = sorted(row["dimension_bits"] for row in idi["internal_symmetry_subspaces"])
    assert dims == [32, 64]
    assert idi["key_schedule_symmetry_break"]["symmetric_round_keys_after_round0"] is True
    assert idi["key_schedule_symmetry_break"]["round_keys_symmetric_by_round"]["period2"][0] == 48
    assert all(c == 0 for c in idi["key_schedule_symmetry_break"]["round_keys_symmetric_by_round"]["period2"][1:])
    std = idi["standard_key_symmetry_break"]
    assert std["initial_plaintext_symmetric_count"] == std["trials"]
    assert std["after_initial_addroundkey_symmetric_count"] == 0
    assert std["internal_difference_zero_after_initial_ark_count"] == 0
    assert std["internal_difference_avg_active_bytes_initial_ark"] > 7.0
    weak = idi["weak_key_symmetry_demo"]
    assert weak["round_key_0_symmetric"] is True
    assert weak["round_key_1_symmetric"] is False
    assert weak["state_symmetric_after_initial_ark"] is True
    assert weak["state_symmetric_after_round1_functions_before_k1"] is True
    assert weak["state_symmetric_after_round1_addroundkey"] is False
    rot = idi["rotational_cryptanalysis"]
    assert rot["sbox_exact_rotation_symmetries_r"] == []
    assert rot["mixcolumns_bit_rotation_commuting_r"] == []
    assert max(rot["sbox_rotation_match_counts_out_of_256"].values()) <= 2
    hs = probes["hybrid_splices"]
    assert hs["verified"] is True
    bct = hs["bct_boomerang_connectivity"]
    assert bct["bct_max"] == 6 and bct["boomerang_uniformity"] == 6
    assert bct["nonzero_bct_pairs"] == 255 * 127
    assert bct["bct_histogram_counts"] == {"2": 31620, "4": 255, "6": 510}
    weak = hs["weak_key_symmetry_run"]
    assert weak["verified"] is True
    assert weak["all_four_consecutive_windows_unsat"] is True
    assert weak["any_four_consecutive_symmetric_round_keys"] is False
    assert weak["max_consecutive_symmetric_round_keys"] == 3
    assert all(x["verified"] for x in weak["three_consecutive_examples"])
    persist = weak["zero_key_symmetry_persistence"]
    assert persist["state_symmetric_after_round1"] is True
    assert persist["state_symmetric_after_round2"] is True
    assert persist["state_symmetric_after_round3"] is False
    assert persist["state_symmetric_after_round10"] is False
    assert len(hs["splice_assessments"]) >= 3
    assert all(x["practical_10_round_blackbox_break"] is False for x in hs["splice_assessments"])
    ss = probes["self_similarity"]
    assert ss["verified"] is True
    assert ss["weak_key_count"] == 10
    assert ss["distinct_fixed_round_key_states"] == 10
    assert ss["distinct_weak_master_keys"] == 10
    assert ss["max_consecutive_equal_round_keys"] == 2
    assert ss["no_three_equal_round_keys"] is True
    assert ss["weak_key_class_fraction_log2"] < -120.0
    assert ss["periodic_key_schedule_for_10_rounds"] is False
    assert ss["slide_attack_transferable"] is False
    assert len(ss["fixed_point_entries"]) == 10
    assert all(e["verified"] is True and e["round_keys_equal_pair_indices"] == [e["expansion_round"] - 1]
               for e in ss["fixed_point_entries"])
    dl = probes["differential_linear"]
    assert dl["verified"] is True
    dl_t = dl["dlct"]
    assert dl_t["dlct_max_abs_nontrivial"] == 32
    assert dl_t["dlct_uniformity_nontrivial"] == 32
    assert dl_t["dlct_max_normalized_bias_log2"] == -3.0
    assert dl_t["dlct_histogram_nontrivial"] == {"8": 21420, "16": 18870, "24": 13260, "32": 3315}
    assert dl_t["nonzero_b_dlct_pairs"] == 56865
    assert dl_t["zero_b_dlct_pairs"] == 8160
    assert dl_t["total_nontrivial_pairs"] == 65025
    mx = probes["mixture_exchange"]
    assert mx["verified"] is True
    assert mx["all_identities_hold"] is True
    assert mx["trials"] == 48
    assert mx["lemma1_one_round_diagonal_to_column_matches"] == 48
    assert mx["lemma2_one_round_column_to_mixed_matches"] == 48
    assert mx["theorem1_two_round_diagonal_to_mixed_matches"] == 48
    assert mx["four_round_exchange_difference_relation_matches"] == 48
    assert mx["practical_10_round_blackbox_break"] is False
    aim = probes["algebraic_immunity"]
    assert aim["verified"] is True
    assert aim["coordinate_ai_degrees"] == [4] * 8
    assert aim["all_nonzero_output_combinations"] == 255
    assert aim["ai_histogram_nonzero_combinations"] == {"4": 255}
    assert aim["min_ai_nonzero_combinations"] == 4
    assert aim["max_ai_nonzero_combinations"] == 4
    assert aim["degree_le3_annihilator_exists"] is False
    dv = probes["divination_heuristics"]
    assert dv["verified"] is True
    assert dv["method_count"] >= 5
    assert set(dv["methods"]) >= {
        "meihua_yishu", "liuyao_najia", "qimen_dunjia",
        "ganzhi_wuxing", "xiantian_houtian_bagua",
    }
    for row in dv["methods"].values():
        assert row["reproducible"] is True
        assert row["different_context_varies"] is True
        assert abs(row["key_byte_rank_z_score"]) < 4.0
        assert abs(row["hamming_z_score"]) < 4.0
        assert row["cube_10round_all_zero"] is False
        assert len(row["cube_16bit_bits"]) == 16
    yy = probes["yin_yang_heuristics"]
    assert yy["verified"] is True
    assert yy["method_count"] >= 5
    assert set(yy["methods"]) >= {
        "yinyang_complement", "taiji_sixiang", "wuxing_shengke",
        "luoshu_duigong", "bagua_cuogua_zonggua",
    }
    for row in yy["methods"].values():
        assert row["reproducible"] is True
        assert row["different_context_varies"] is True
        assert abs(row["key_byte_rank_z_score"]) < 4.0
        assert abs(row["complement_pair_rank_z_score"]) < 4.0
        assert abs(row["hamming_z_score"]) < 4.0
        assert row["cube_10round_all_zero"] is False
        assert len(row["cube_16bit_bits"]) == 16
    sbox_audit = yy["sbox_opposition_audit"]
    assert sbox_audit["verified_no_opposition_symmetry"] is True
    assert sbox_audit["sbox_complement_equal_count"] == 2
    assert sbox_audit["sbox_bit_reverse_equal_count"] == 0
    assert sbox_audit["sbox_nibble_swap_equal_count"] == 2
    cipher_audit = yy["cipher_complement_audit"]
    assert cipher_audit["verified_no_complement_relation"] is True
    assert cipher_audit["key_schedule_complement_matches_excluding_round0"] == 0
    dep = probes["dependency_mitm"]
    assert dep["diffusion_round_all16"] == 2
    assert dep["disjoint_value_mitm_boundary_found"] is False
    assert all(row["forward_minus_backward_disjoint_pairs"] == 0
               for row in dep["boundary_table"])
    wide = probes["wide_trail_bounds"]
    assert wide["sbox_bounds"]["ddt_max"] == 4
    assert wide["sbox_bounds"]["lat_max_abs_nonzero"] == 32
    assert all(row["beats_bruteforce_2_128"] is False for row in wide["rounds"])
    alg = probes["algebraic_structure"]
    assert alg["verified"] is True
    assert alg["sbox"]["sbox_degree"] == 7
    assert alg["sbox"]["quadratic_relations"] == 39
    assert alg["equation_system"]["total_sboxes"] == 200
    assert alg["equation_system"]["total_quadratic_equations_10_rounds"] == 7800
    struct = probes["structure_search"]
    assert struct["verified"] is True
    imp = struct["impossible_differential"]
    assert imp["verified"] is True and imp["zero_diagonal_hits"] == 0
    ks = struct["key_schedule_bridge"]
    assert ks["verified"] is True
    assert ks["linear_rank"] == 448 and ks["affine_rank"] == 449
    assert ks["linear_relations_count"] == 960
    assert ks["extra_hidden_linear_bridge_found"] is False
    kd = struct["key_schedule_differential"]
    assert kd["verified"] is True
    assert kd["min_active_subword_sboxes"] == 4
    kex = struct["key_schedule_differential_exact"]
    assert kex["verified"] is True
    assert kex["exact_min_active_subword_sboxes"] == 4
    assert kex["active_sbox_count"] == 4
    assert kex["ddt_counts"] == [4, 4, 4, 4]
    assert kex["trail_probability_log2"] == -24.0
    assert kex["probability_upper_bound_log2"] == -24.0
    assert kex["global_probability_optimal"] is True
    assert kex["witness"]["verified"] is True
    assert kex["witness"]["round_key_differences_match"] is True
    assert kex["practical_10_round_blackbox_break"] is False
    rkc = struct["related_key_cipher_differential"]
    assert rkc["verified"] is True
    assert rkc["mixcolumns_linear_terms_verified"] is True
    assert rkc["active_cipher_sboxes_lower_bound"] >= 22
    assert rkc["beats_bruteforce_2_128"] is False
    assert rkc["single_trail_data_lower_bound_log2"] > 128.0
    assert rkc["min_single_trail_dp_log2_upper_bound"] <= -132.0
    assert rkc["best_active_cipher_sboxes_found"] >= rkc["active_cipher_sboxes_lower_bound"]
    rkb = struct["related_key_boomerang_split"]
    assert rkb["verified"] is True
    assert rkb["mixcolumns_linear_terms_verified"] is True
    assert rkb["min_total_active_sboxes_lower_bound"] >= 22
    assert rkb["min_standard_boomerang_data_log2_lower_bound"] > 128.0
    assert rkb["beats_bruteforce_2_128"] is False
    assert [(sp["upper_rounds"], sp["lower_rounds"]) for sp in rkb["splits"]] == [(3, 7), (5, 5), (7, 3)]
    assert all(sp["verified"] is True for sp in rkb["splits"])
    assert all(sp["standard_boomerang_data_log2_lower_bound"] >= 12 * sp["total_active_sboxes_lower_bound"] - 1e-9
               for sp in rkb["splits"])
    ext = probes["round_extension"]
    assert ext["verified"] is True
    assert ext["stripping_equivalence_verified"] is True
    assert ext["final_round_key_bytes_needed"] == 16
    assert ext["final_round_key_bits_needed"] == 128
    assert ext["known_final_key_demo"]["verified"] is True
    assert ext["practical_6_round_blackbox_break"] is False
    assert ext["practical_10_round_blackbox_break"] is False
    assert all(row["below_bruteforce_2_128"] is False
               for row in ext["boomerang_single_trail_bounds"])
    sat = probes["sat_bounded"]
    assert sat["full_10_solved"] is False
    assert sat["entries"][0]["rounds"] == 10
    assert sat["entries"][0]["status"] == "timeout"
    assert all(item["practical_10_round_blackbox_break"] is False
               for item in result["hybrid_attempts"])
    assert "negative" in result["model_boundary"].lower() or "no practical" in result["model_boundary"].lower()
    markdown = transfer.to_markdown(result)
    assert "跨密码方法迁移" in markdown and "no_practical_blackbox_break" in markdown


def test_method_transfer_tamper_detection():
    result = transfer.run_transfer_lab(10, seed=1, **FAST)
    tampered = dict(result)
    tampered["practical_blackbox_break"] = True
    assert transfer.verify_transfer_lab(tampered)["ok"] is False
    tampered2 = dict(result)
    tampered2["probes"] = dict(result["probes"])
    tampered2["probes"]["subspace_trail"] = dict(result["probes"]["subspace_trail"])
    tampered2["probes"]["subspace_trail"]["extends_beyond_2_rounds"] = True
    assert transfer.verify_transfer_lab(tampered2)["ok"] is False


def test_method_transfer_encoder_shapes():
    one = transfer.encode_aes_cnf(1, "000102030405060708090a0b0c0d0e0f",
                                  "00112233445566778899aabbccddeeff")
    ten = transfer.encode_aes_cnf(10, "000102030405060708090a0b0c0d0e0f",
                                  "00112233445566778899aabbccddeeff")
    assert one["num_vars"] < ten["num_vars"]
    assert one["num_clauses"] < ten["num_clauses"]
    assert ten["num_clauses"] > 400000
    assert one["ciphertext_hex"] == "b5f99471dbcf93fe17d6cfa06c61a619"


def test_method_transfer_pipeline_replay_and_contract(tmp_path):
    conn = init_db(tmp_path / "aes_transfer.sqlite3")
    kb.ingest_all(conn)
    assert capabilities.find("aes", "method-transfer", "transfer-lab")
    exp = pipeline.run_experiment(
        conn, "aes", "method-transfer", max_rounds=10,
        config_extra={"seed": 42, **FAST},
    )
    assert exp["status"] == "completed"
    best = exp["best_result"]
    assert best["verified"] is True
    assert best["status"] == "no_practical_blackbox_break"
    assert best["practical_blackbox_break"] is False
    assert best["blackbox_key_recovered"] is False
    assert best["recovered_key_hex"] is None
    runs = query(conn, "SELECT * FROM runs WHERE experiment_id=?", (exp["id"],))
    assert len(runs) == 1 and runs[0]["round_index"] == 10
    metrics = {r["metric"]: r["value"] for r in query(
        conn, "SELECT metric,value FROM results WHERE experiment_id=?", (exp["id"],),
    )}
    assert metrics["practical_blackbox_break"] == 0.0
    assert metrics["transfer_probes"] == 17.0
    evidence_rows = query(conn, "SELECT * FROM evidence WHERE experiment_id=?", (exp["id"],))
    assert evidence_rows and evidence_rows[0]["kind"] == "experiment_bundle"
    replay = pipeline.replay_experiment(conn, str(exp["id"]))
    assert replay["status"] == "completed"
    assert replay["best_result"]["status"] == best["status"]
    repro = pipeline.reproduction_check(conn, str(exp["id"]))
    assert repro["ok"] is True and repro["mismatches"] == []
    check = contracts.check_experiment(conn, str(exp["id"]))
    assert check["contract"]["claim_type"] == "method-transfer"
    assert check["ok"] is True
    assert check["verdict"] == "pass"
    assert check["unsupported_phrases"] == []
    assert any("跨密码方法迁移" in claim and "负结果" in claim
               for claim in check["allowed_claims"])
    report = Path(exp["report_path"])
    report.write_text(
        report.read_text(encoding="utf-8") + "\n本实验完成了标准黑盒 AES 破解。\n",
        encoding="utf-8",
    )
    bad = contracts.check_experiment(conn, str(exp["id"]))
    assert bad["ok"] is False
    assert bad["unsupported_phrases"]
    conn.close()


def test_method_transfer_agent_tool_non_record_path():
    ctx = ToolContext(conn=None, workspace=Path("."))
    result = execute_tool(
        "aes_attack",
        {"mode": "transfer", "rounds": 10, "seed": 3,
         "cube_dim8": 1, "cube_dim12": 0, "cube_dim16": 0, "cube_dim20": 0,
         "structured_cubes": 0, "yoyo_trials": 4, "subspace_samples": 36,
         "sat_timeout": 0.5, "sat_partial_tests": []},
        ctx,
    )
    assert result["ok"] is True
    assert result["result"]["status"] == "no_practical_blackbox_break"
    assert result["result"]["practical_blackbox_break"] is False
    blocked = execute_tool(
        "aes_attack", {"mode": "transfer", "variant": "AES-256", "rounds": 10}, ctx,
    )
    assert blocked["ok"] is False
