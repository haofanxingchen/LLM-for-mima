from symagent.analysis import impossible
from symagent.analysis.registry import run_search


def test_zero_to_nonzero_is_impossible():
    result = impossible.check_for("present", 2, 0, 1, timeout=10)
    assert result.status == "impossible"
    assert result.impossible


def test_one_round_differential_is_possible():
    differential = run_search("present", "differential", 1, timeout=20)
    result = impossible.check_for(
        "present", 1,
        int(differential["input_diff"], 16),
        int(differential["output_diff"], 16),
        timeout=10,
    )
    assert result.status == "possible"
    assert not result.impossible
    assert result.witness.get("trail")


def test_search_single_bit_finds_impossible_pair():
    result = impossible.search_single_bit(
        "present", 3, max_pairs=8, seed=1, timeout=3, workers=4
    )
    assert result["status"] == "impossible"
    assert result["input_diff"]
    assert result["output_diff"]


def test_impossible_registry_integration():
    data = run_search(
        "present", "impossible-differential", 2,
        input_diff=0, output_diff=1,
    )
    assert data["status"] == "impossible"
    assert data["impossible"]
