from __future__ import annotations

from symagent.analysis.aes_blackbox_6r import (
    blackbox_5r_multiple_of_8_distinguisher,
    blackbox_6r_small_scale_aes_partial_sums_attack,
    blackbox_mixture_differential_distinguisher,
)


def test_blackbox_6r_small_scale_aes_partial_sums_full_key_recovery():
    res = blackbox_6r_small_scale_aes_partial_sums_attack(max_sets=8, seed=42)
    assert res["verified"] is True
    assert res["rounds"] == 6
    assert res["final_column_candidates"] == [1, 1, 1, 1]
    assert res["recovered_master_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True
    assert 5 <= res["sets_used"] <= 8


def test_blackbox_mixture_differential_distinguisher():
    res = blackbox_mixture_differential_distinguisher(aes_trials=64, sr_pairs=130000, seed=42)
    assert res["verified"] is True
    assert res["aes128_2r_full_mixture_invariance"] == "64/64"
    assert res["sr4_zero_inv_diag_collisions"] >= 1
    assert res["sr4_mixture_pair_exact_matches"] == f"{res['sr4_zero_inv_diag_collisions']}/{res['sr4_zero_inv_diag_collisions']}"


def test_blackbox_5r_multiple_of_8_distinguisher():
    res = blackbox_5r_multiple_of_8_distinguisher(num_cosets=2, seed=42)
    assert res["verified"] is True
    assert res["r5_mod8_zero"] == "8/8"
