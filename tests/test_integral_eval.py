from symagent.analysis import integral_eval
from symagent.analysis.registry import run_search


def test_parse_bits_ranges():
    assert integral_eval.parse_bits("0-3") == [0, 1, 2, 3]
    assert integral_eval.parse_bits("0,2,4") == [0, 2, 4]
    assert integral_eval.parse_bits("0-2,5") == [0, 1, 2, 5]


def test_present_5r_4th_order_rightmost_bit_is_balanced():
    result = integral_eval.evaluate(
        "present", 5, list(range(4)), keys=2, bases=1, seed=7
    )
    assert result.status == "empirical"
    assert result.data_log2 == 4
    assert 0 in result.balanced_bits
    assert result.balanced_mask


def test_present_7r_16th_order_rightmost_bit_is_balanced():
    result = integral_eval.evaluate(
        "present", 7, list(range(16)), keys=1, bases=1, seed=11, timeout=120
    )
    assert result.status == "empirical"
    assert result.data_log2 == 16
    assert 0 in result.balanced_bits


def test_integral_registry_integration():
    data = run_search("present", "integral", 5, engine="empirical",
                      active_bits=list(range(4)), keys=2, bases=1)
    assert data["status"] == "empirical"
    assert data["kind"] == "integral-empirical"
    assert data["balanced_bits_count"] >= 1
