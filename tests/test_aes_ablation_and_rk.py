from __future__ import annotations

from symagent.analysis.aes_10r_ablation import run_all_10r_ablations
from symagent.analysis.aes_rk_192_256 import (
    reproduce_rk_9_10r_aes192_256,
    verify_fips197_vectors,
    verify_rk_local_collisions_empirical,
)


def test_aes128_10r_structural_ablation_suite():
    res = run_all_10r_ablations(seed=42)
    assert res["verified"] is True
    assert res["ablation_1_linear_sbox"]["ablated_10r_prediction_accuracy"] == "32/32"
    assert res["ablation_2_no_mixcolumns"]["decoupled_bytes_detected"] == "16/16"
    assert res["ablation_3_no_shiftrows"]["ablated_cross_column_flips"] == "0/64"
    assert res["ablation_3_no_shiftrows"]["cpsat_10r_active_sboxes_no_sr"] == 25
    assert res["ablation_4_identical_keys_slide"]["ablated_10r_slide_invariance"] == "64/64"


def test_fips197_aes192_aes256_vectors_and_rk_local_collisions():
    vec = verify_fips197_vectors()
    assert vec["verified"] is True
    emp = verify_rk_local_collisions_empirical(trials=64, seed=42)
    assert emp["verified"] is True
    assert emp["aes256_r2_full_1byte_rk_diff"] == "64/64"
    assert emp["aes192_r1_zero_diff_and_r2_3byte_rk_diff"] == "64/64"


def test_rk_9_10r_aes192_256_cpsat_reproduction():
    res = reproduce_rk_9_10r_aes192_256(timeout=10.0, seed=42)
    assert res["verified"] is True
    trails = res["cpsat_rk_trails"]
    assert trails["aes256_9r_rk"]["total_active_sboxes"] < 35
    assert trails["aes256_10r_rk"]["total_active_sboxes"] < 35
    assert trails["aes192_9r_rk"]["total_active_sboxes"] < 35
    assert trails["aes192_10r_rk"]["total_active_sboxes"] < 35
