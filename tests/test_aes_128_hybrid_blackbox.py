from __future__ import annotations

from symagent.analysis.aes_128_hybrid_blackbox import (
    hybrid_6r_partial_sums_keyschedule_attack,
    prove_aes128_boomerang_sandwich_barrier,
    sweep_aes128_1r_to_10r_blackbox_phase_transition,
)


def test_hybrid_6r_partial_sums_keyschedule_attack():
    res = hybrid_6r_partial_sums_keyschedule_attack(num_sets=4, seed=42)
    assert res["verified"] is True
    assert res["sets_used"] == 4
    assert res["data_reduction_percent"] == 33.3
    assert res["recovered_master_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True


def test_prove_aes128_boomerang_sandwich_barrier():
    res = prove_aes128_boomerang_sandwich_barrier(timeout=15.0)
    assert res["verified"] is True
    assert res["proven_subround_optimal_active_sboxes"] == {1: 1, 2: 5, 3: 9, 4: 25}
    for row in res["boomerang_sandwich_ladder"]:
        if row["rounds"] >= 7:
            assert row["below_2_minus_128_barrier"] is True


def test_sweep_aes128_1r_to_10r_blackbox_phase_transition():
    res = sweep_aes128_1r_to_10r_blackbox_phase_transition(seed=42)
    assert res["verified"] is True
    assert len(res["sweep"]) == 10
    assert res["sweep"][2]["lambda_1byte_balanced_bytes"] == "16/16"
    assert res["sweep"][3]["lambda_1byte_balanced_bytes"] != "16/16"
