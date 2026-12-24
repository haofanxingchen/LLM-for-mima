from __future__ import annotations

from symagent.analysis import aes_blackbox_frontier


def test_prove_10r_aes_wide_trail_optimal_55():
    res = aes_blackbox_frontier.prove_10r_wide_trail_optimal(timeout=20.0)
    assert res["verified"] is True
    assert res["status"] == "optimal"
    assert res["proven_optimal_active_sboxes"] == 55
    assert res["single_trail_dp_upper_bound_log2"] == -330


def test_blackbox_5r_aes_yoyo_probe():
    res = aes_blackbox_frontier.blackbox_5r_aes_yoyo_distinguisher(trials=256, seed=42)
    assert res["verified"] is True
    assert res["r2_full_yoyo_preserved"] == "64/64"


def test_blackbox_5r_small_scale_aes_integral_key_recovery():
    res = aes_blackbox_frontier.blackbox_5r_small_scale_aes_integral_attack(seed=42)
    assert res["verified"] is True
    assert res["r4_full_1diag_balanced_nibbles"] == "16/16"
    assert res["recovered_master_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True
