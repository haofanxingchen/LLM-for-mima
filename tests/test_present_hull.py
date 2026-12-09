from symagent.analysis import present_hull


def test_present_hull_estimate_smoke():
    result = present_hull.estimate(3, max_trails=3, timeout=20)
    assert result["ok"] is True
    assert result["trail_count"] >= 1
    assert result["log2_lower_bound"] >= result["best_log2"]
