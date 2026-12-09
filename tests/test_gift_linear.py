from symagent.analysis import gift_linear


def test_gift_linear_cpsat_is_verified():
    result = gift_linear.search(3, objective="weight", timeout=30)
    assert result["status"] == "optimal"
    assert result["verified"] is True
    verification = gift_linear.verify_trail(result["trail"])
    assert verification["ok"] is True
    assert abs(verification["correlation_log2"] - result["correlation_log2"]) < 1e-9
