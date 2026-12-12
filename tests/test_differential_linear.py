from symagent.analysis import differential_linear
from symagent.analysis.registry import run_search


def test_differential_linear_present_estimate():
    result = differential_linear.plan_for("present", 2, 2, timeout=30, workers=4)
    assert result.verified
    assert result.dl_correlation_log2 == (
        result.differential_log2 + result.linear_correlation_log2
    )
    assert result.dl_bias_log2 == result.dl_correlation_log2 - 1.0
    assert result.data_log2 == -2.0 * result.dl_correlation_log2
    assert result.middle_diff


def test_differential_linear_registry_integration():
    data = run_search(
        "present", "differential-linear", 4,
        differential_rounds=2, linear_rounds=2, timeout=30,
    )
    assert data["method"] == "differential-linear"
    assert data["kind"] == "differential-linear-characteristic"
    assert data["verified"]
