from symagent.analysis import alzette_trail
from symagent.analysis.registry import run_search


def test_alzette_four_round_trail_verified():
    result = alzette_trail.search(4, beam_width=12, candidates=6)
    assert result.verified
    assert result.probability_log2 <= 0
    assert result.verification["ok"]


def test_alzette_registry_integration():
    data = run_search("alzette", "differential", 2, timeout=30)
    assert data["cipher"] == "alzette"
    assert data["verified"]
