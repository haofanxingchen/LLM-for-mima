from symagent.analysis import boomerang
from symagent.analysis.registry import run_search


def test_boomerang_present_estimate():
    result = boomerang.plan_for("present", 2, 2, timeout=30, workers=4)
    assert result.verified
    assert result.boomerang_log2 == 2.0 * (
        result.upper_probability_log2 + result.lower_probability_log2
    )
    assert result.data_log2 == -result.boomerang_log2 + 2.0
    assert result.middle_diff


def test_boomerang_registry_integration():
    data = run_search("present", "boomerang", 4, upper_rounds=2, lower_rounds=2, timeout=30)
    assert data["method"] == "boomerang"
    assert data["kind"] == "boomerang-characteristic"
    assert data["verified"]
