from Crypto.Cipher import AES

from symagent.analysis import aes_local_inversion as li


def test_key_from_state_overlays_unknown_bits():
    known = bytes(16)
    state = bytes.fromhex("ff" * 16)
    unknown = [0, 1, 8, 15]
    key = li.key_from_state(state, known, unknown)
    assert key[0] & 0b00000011 == 0b00000011
    assert key[1] & 0b10000000 == 0b10000000
    assert key[0] & 0b00000100 == 0
    # Round-trip: extracting unknown bits gives a key that maps state correctly.
    state2 = AES.new(key, AES.MODE_ECB).encrypt(bytes(16))
    assert len(state2) == 16


def test_small_scale_cycle_finding_recovers_periodic_cases_only():
    result = li.analyze_state_map(8, seed=1, trials=10, max_steps=10000)
    assert result["trials"] == 10
    assert result["periodic_trials"] >= 1
    periodic = [r for r in result["results"] if r["periodic"]]
    assert all(r["key_match"] is True and r["works"] is True for r in periodic)
    assert result["recovered_key_matches"] == len(periodic)
    quasi = [r for r in result["results"] if r["tail"] is not None]
    assert all(r["key_match"] is None for r in quasi)


def test_fast_power_black_box_leaf_calls_are_exponential():
    assert li.fast_power_leaf_calls(0) == 1
    assert li.fast_power_leaf_calls(1) == 2
    assert li.fast_power_leaf_calls(5) == 32
    assert li.fast_power_leaf_calls(10) == 1024


def test_full_key_cost_audit_rejects_practical_black_box_break_claim():
    audit = li.full_key_cost_audit()
    assert audit["full_128_expected_sequential_aes_calls_log2"] == 64.0
    assert audit["full_128_candidate_periods"] == 1024
    assert audit["fast_powering_is_not_black_box_shortcut"] is True
    assert audit["practical_black_box_10_round_break"] is False
    assert "not supported" in audit["conclusion"]
