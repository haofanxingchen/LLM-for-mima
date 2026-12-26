import pytest

from symagent.analysis import division
from symagent.analysis.registry import run_search


def test_present_monomial_relation_contains_full_degree():
    from symagent.analysis.spn_ciphers import PRESENT

    relation = division.monomial_relation(PRESENT.sbox)
    assert (0, 0) in relation
    assert (15, 15) in relation


def test_present_6r_division_balanced_low_bits():
    result = division.search_for(
        "present", 6, list(range(16)), timeout=20, workers=4, bits=range(5)
    )
    assert result.status == "optimal"
    assert result.balanced_bits == [0, 1, 2, 3, 4]


def test_present_7r_bit0_not_balanced_by_division():
    result = division.search_for(
        "present", 7, list(range(16)), timeout=20, workers=4, bits=[0]
    )
    assert result.balanced_bits == []


def test_division_search_supports_gf2_linear_and_rejects_unknown():
    result = division.search_for("skinny", 1, list(range(4)), timeout=10, workers=4, bits=[0, 1])
    assert result.status == "optimal"
    with pytest.raises(ValueError):
        division.search_for("aes", 5, list(range(16)), bits=[0])


def test_division_registry_integration():
    data = run_search(
        "present", "integral", 6, engine="division-property",
        active_bits=list(range(16)), bits=[0, 1, 2, 3, 4],
    )
    assert data["kind"] == "division-property"
    assert data["balanced_bits_count"] == 5
    assert data["verified"]
