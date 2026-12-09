from symagent.analysis import gift_hull


def test_gift_hull_estimate_smoke():
    result = gift_hull.estimate(2, max_trails=2, timeout=20)
    assert result["ok"] is True
    assert result["trail_count"] >= 1
    assert result["best_log2"] <= 0
    assert result["log2_lower_bound"] >= result["best_log2"]
