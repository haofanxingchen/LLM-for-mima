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


def test_auto_impossible_differential_search():
    data = impossible.auto_search(
        "present", 4, timeout=20, workers=4, verify=True,
    )
    assert data["status"] == "impossible"
    assert data["impossible"] and data["verified"]
    assert data["input_diff"] and data["output_diff"]
    assert data["proof"]["type"] == "ternary-miss-in-the-middle"
    assert int(data["proof"]["conflict_mask"], 16) != 0
    assert data["cp_sat"]["status"] == "impossible"
    # Registry dispatch without fixed endpoints uses the automated search.
    data2 = run_search("skinny", "impossible-differential", 3, timeout=20)
    assert data2["method"] == "impossible-differential"
    assert data2["status"] == "impossible" and data2["verified"]
    # LED/MIDORI use the hybrid ternary MITM + bounded CP-SAT endpoint scan.
    for cipher, rounds in (("led", 3), ("midori", 2)):
        data3 = impossible.auto_search(
            cipher, rounds, timeout=15, workers=4, verify=True,
        )
        assert data3["status"] == "impossible", cipher
        assert data3["verified"] is True, cipher
        assert data3["proof"]["type"] in (
            "ternary-miss-in-the-middle", "bounded-cpsat-candidate-scan",
        )
