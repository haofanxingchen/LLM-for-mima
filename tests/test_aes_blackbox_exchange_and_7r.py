from __future__ import annotations

from symagent.analysis.aes_7r_diff_enum import verify_aes128_7r_differential_enumeration_compression
from symagent.analysis.aes_blackbox_exchange import (
    benchmark_5r_aes128_retracing_boomerang,
    blackbox_exchange_attack_verification,
)


def test_blackbox_exchange_attack_verification():
    res = blackbox_exchange_attack_verification(aes_trials=64, sr_cosets=4, seed=42)
    assert res["verified"] is True
    assert res["aes128_1r_intra_diag_exchange_exact"] == "64/64"
    assert res["sr5_blackbox_exchange_distinguisher"]["exchanged_same_inv_diag_hits"] == 0
    assert res["sr6_control_exchange"]["exchanged_same_inv_diag_hits"] >= 1


def test_aes128_7r_differential_enumeration_compression():
    res = verify_aes128_7r_differential_enumeration_compression(trials=256, seed=42)
    assert res["verified"] is True
    assert res["exact_16byte_state_in_ddt_set"] == "256/256"
    assert 15.5 <= res["avg_ddt_local_ambiguity_bits"] <= 17.0


def test_5r_aes128_retracing_boomerang_benchmark():
    res = benchmark_5r_aes128_retracing_boomerang(num_keys=1, max_attempts_per_key=3, seed=42)
    assert res["verified"] is True
    assert res["keys_recovered_and_verified"] == "1/1"
    assert res["runs"][0]["key_matched"] is True
    assert res["runs"][0]["reencryption_verified"] is True
