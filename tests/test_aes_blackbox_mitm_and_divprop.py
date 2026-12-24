from __future__ import annotations

from symagent.analysis.aes_blackbox_mitm import (
    blackbox_4r_sr_ds_mitm_16cp_attack,
    verify_aes128_3r_ds_mitm_parameterization,
)
from symagent.analysis.aes_division_property import prove_aes128_division_property_integral_barrier


def test_aes128_3r_ds_mitm_9byte_parameterization():
    res = verify_aes128_3r_ds_mitm_parameterization(trials=16, seed=42)
    assert res["verified"] is True
    assert res["parameters_bytes"] == 9
    assert res["trials_exact_255byte_match"] == "16/16"


def test_blackbox_4r_sr_ds_mitm_16cp_key_recovery():
    res = blackbox_4r_sr_ds_mitm_16cp_attack(seed=42)
    assert res["verified"] is True
    assert res["chosen_plaintexts_used"] == 16
    assert res["column_mitm_matches"] == [1, 1, 1, 1]
    assert res["recovered_master_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True


def test_aes128_division_property_integral_barrier():
    res = prove_aes128_division_property_integral_barrier(timeout=10.0)
    assert res["verified"] is True
    assert res["r3_full_1byte_balanced_bytes"] == "16/16"
    assert res["r4_full_1diag_balanced_bytes"] == "16/16"
    assert res["r5_1diag_byte0_balanced"] is False
    assert res["r5_unit_vector_witness_degree_sums"][-1] == 1
