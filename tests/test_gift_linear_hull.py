from symagent.analysis import gift_linear_hull


def test_gift_linear_hull_smoke():
    result = gift_linear_hull.estimate(2, max_trails=2, timeout=20)
    assert result["ok"] is True
    assert result["trail_count"] >= 1
    assert result["best_correlation_log2"] <= 0
    assert result["log2_sum_squares"] >= 2 * result["best_correlation_log2"]
