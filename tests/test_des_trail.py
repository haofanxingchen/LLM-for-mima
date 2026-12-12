from symagent.analysis import des_trail
from symagent.analysis.registry import run_search


def test_des_one_and_two_round_trails_verified():
    for rounds in (1, 2):
        result = des_trail.search(rounds, beam_width=8, candidates=6)
        assert result.verified
        assert result.verification["ok"]
        assert result.probability_log2 <= 0


def test_des_registry_integration():
    data = run_search("des", "differential", 2, timeout=30)
    assert data["cipher"] == "des"
    assert data["status"] == "heuristic"
    assert data["verified"]
