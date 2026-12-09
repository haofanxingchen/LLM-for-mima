from symagent.analysis import gift_diff


def test_gift_differential_cpsat_is_verified():
    result = gift_diff.search(2, objective="weight", timeout=30)
    assert result.status == "optimal"
    assert result.verified is True
    assert result.probability_log2 is not None
    verification = gift_diff.verify_trail(result.trail)
    assert verification["ok"] is True
    assert abs(verification["probability_log2"] - result.probability_log2) < 1e-9
