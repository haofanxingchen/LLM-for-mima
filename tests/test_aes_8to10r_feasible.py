from __future__ import annotations

from symagent.analysis.aes_8to10r_feasible import (
    cache_timing_10r_aes128_attack,
    cpa_power_10r_aes128_attack,
    dfa_10r_aes128_single_fault,
    rebound_8r_aes128_known_key_inbound,
)


def test_dfa_10r_aes128_single_fault():
    res = dfa_10r_aes128_single_fault(seed=42)
    assert res["verified"] is True
    assert res["faults_injected"] == 1
    assert res["recovered_key_hex"] == res["master_key_hex"]


def test_cache_timing_10r_aes128_attack():
    res = cache_timing_10r_aes128_attack(seed=42)
    assert res["verified"] is True
    assert res["recovered_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True


def test_cpa_power_10r_aes128_attack():
    res = cpa_power_10r_aes128_attack(seed=42)
    assert res["verified"] is True
    assert res["recovered_key_hex"] == res["master_key_hex"]
    assert res["reencryption_verified"] is True


def test_rebound_8r_aes128_known_key_inbound():
    res = rebound_8r_aes128_known_key_inbound(num_solutions=8, seed=42)
    assert res["verified"] is True
    assert res["inbound_pairs_independently_verified"] == "8/8"
