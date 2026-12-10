import pytest

pytest.importorskip("z3")

from symagent.analysis import present_diff, present_smt
from symagent.analysis.registry import run_search


def test_present_smt_short_trail_matches_sat_weight():
    smt = present_smt.search(2, timeout=30)
    sat = present_diff.search(2, timeout=30)
    assert smt.status == "optimal"
    assert smt.verified is True
    assert smt.probability_log2 == pytest.approx(-4.0)
    assert smt.probability_log2 == pytest.approx(sat.probability_log2)
    assert smt.active_sboxes == sat.active_sboxes == 2
    assert len(smt.trail) == 2


def test_present_smt_registry_engine():
    data = run_search("present", "differential", 2, engine="smt", timeout=30)
    assert data["status"] == "optimal"
    assert data["verified"] is True
    assert data["probability_log2"] == pytest.approx(-4.0)
