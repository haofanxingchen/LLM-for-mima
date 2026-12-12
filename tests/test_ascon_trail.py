from symagent.analysis import ascon_trail
from symagent.analysis.registry import run_search


def test_ascon_one_round_trail_verified():
    result = ascon_trail.search(1, timeout=90, workers=8)
    assert result.status == "optimal"
    assert result.verified
    assert result.verification["ok"]
    assert result.probability_log2 <= 0


def test_ascon_registry_integration():
    data = run_search("ascon", "differential", 1, timeout=90)
    assert data["cipher"] == "ascon"
    assert data["verified"]
