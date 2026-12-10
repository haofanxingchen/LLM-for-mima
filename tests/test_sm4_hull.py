from symagent.analysis import sm4_hull


def test_sm4_hull_three_rounds_returns_verified_bound():
    result = sm4_hull.estimate(3, max_trails=2, timeout=30, workers=4, same_weight=True)
    assert result["ok"] is True
    assert result["cipher"] == "sm4"
    assert result["trail_count"] >= 1
    assert result["log2_lower_bound"] <= 0
    assert result["gap_log2"] >= 0
    for trail in result["trails"]:
        assert trail["verified"] is True
        assert trail["verification"]["ok"] is True
