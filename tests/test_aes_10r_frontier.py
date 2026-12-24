from __future__ import annotations

from symagent.analysis import aes_10r_frontier


def test_piret_quisquater_2fault_full_10r_aes128_recovery():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    res = aes_10r_frontier.piret_quisquater_r8_dfa(key, num_faults=2, seed=42)
    assert res["verified"] is True
    assert res["key_matched"] is True
    assert res["rounds"] == 10
    assert res["faulty_ciphertexts"] == 2
    assert res["blackbox_break"] is False
    assert res["recovered_master_key_hex"] == key.hex()


def test_piret_quisquater_2fault_random_keys():
    for seed in (7, 19, 101):
        res = aes_10r_frontier.piret_quisquater_r8_dfa(num_faults=2, seed=seed)
        assert res["verified"] is True
        assert res["key_matched"] is True


def test_biclique_10r_aes128_subspace_verification():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    res = aes_10r_frontier.biclique_10r_subspace_verification(key, seed=42)
    assert res["verified"] is True
    assert res["key_matched"] is True
    assert res["rounds"] == 10
    assert res["blackbox_practical_break"] is False
    assert res["recovered_key_hex"] == key.hex()
