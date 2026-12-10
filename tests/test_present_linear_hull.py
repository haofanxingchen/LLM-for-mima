from symagent.analysis import present_linear_hull


def test_present_linear_hull_smoke():
    result = present_linear_hull.estimate(3, max_trails=2, timeout=20)
    assert result["ok"] is True
    assert result["trail_count"] >= 1
    assert result["best_correlation_log2"] <= 0
    assert result["log2_sum_squares"] >= 2 * result["best_correlation_log2"]


def test_present_linear_hull_same_weight_blocking():
    result = present_linear_hull.estimate(3, max_trails=3, timeout=20, same_weight=True)
    assert result["ok"] is True
    assert result["trail_count"] >= 1
    assert "same-weight" in result["note"]


def test_present_linear_hull_endpoint_scan():
    result = present_linear_hull.scan_endpoints(3, attempts=2, max_trails=2, timeout=20)
    assert result["ok"] is True
    assert result["endpoint_scan"] is True
    assert result["attempts"] == 2
