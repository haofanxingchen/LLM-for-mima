from symagent.analysis import piccolo_trail
from symagent.analysis.registry import run_search


def test_piccolo_one_and_two_round_trails_verified():
    first = piccolo_trail.search(1, beam_width=6, candidates=3)
    assert first.verified
    assert first.verification["ok"]
    assert first.probability_log2 <= 0

    second = piccolo_trail.search(2, beam_width=6, candidates=3)
    assert second.verified
    assert second.verification["ok"]


def test_piccolo_registry_integration():
    data = run_search("piccolo", "differential", 1, timeout=60)
    assert data["status"] == "heuristic"
    assert data["verified"]
