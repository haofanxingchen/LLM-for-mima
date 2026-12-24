from __future__ import annotations

from symagent.analysis.aes_blackbox_id import (
    blackbox_5r_small_scale_aes_impossible_diff_attack,
    prove_aes128_impossible_differential_barrier,
    verify_4r_impossible_differential_empirical,
)


def test_prove_aes128_impossible_differential_barrier():
    res = prove_aes128_impossible_differential_barrier(timeout=15.0)
    assert res["verified"] is True
    assert res["r4_result"]["impossible"] is True
    assert res["r4_result"]["status"] == "infeasible"
    assert res["r5_result"]["impossible"] is False
    assert res["r5_result"]["witness_active_bytes_per_state"] == [1, 4, 16, 12, 3, 3]


def test_verify_4r_impossible_differential_empirical():
    res = verify_4r_impossible_differential_empirical(aes_pairs=512, sr_structures=2048, seed=42)
    assert res["verified"] is True
    assert res["aes128_4r_zero_inv_diag_hits"] == 0
    assert res["sr4_zero_inv_diag_hits"] == 0
    assert res["sr5_control_zero_inv_diag_hits"] >= 1


def test_blackbox_5r_sr_impossible_diff_full_key_recovery():
    res = blackbox_5r_small_scale_aes_impossible_diff_attack(seed=42)
    assert res["verified"] is True
    assert res["recovered_master_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True
    assert all(d["remaining_candidates"] == 1 for d in res["diagonal_elimination_stats"])
