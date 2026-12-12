import math

from symagent.analysis import warp_trail
from symagent.analysis.registry import run_search


def test_warp_one_round_matches_ddt_lat_optima():
    diff = warp_trail.search(1, timeout=20, workers=4)
    assert diff.status == "optimal"
    assert diff.probability_log2 == math.log2(4 / 16.0)
    assert diff.verified

    linear = warp_trail.search_linear(1, timeout=20, workers=4)
    assert linear.status == "optimal"
    assert linear.probability_log2 == math.log2(8 / 16.0)
    assert linear.verified


def test_warp_two_round_trails_verified():
    for method in ("differential", "linear"):
        result = (warp_trail.search(2, timeout=20, workers=4)
                  if method == "differential"
                  else warp_trail.search_linear(2, timeout=20, workers=4))
        assert result.status == "optimal"
        assert result.verified
        assert result.verification["ok"]


def test_warp_registry_integration():
    for method in ("differential", "linear"):
        data = run_search("warp", method, 2, timeout=30)
        assert data["status"] == "optimal"
        assert data["verified"]
