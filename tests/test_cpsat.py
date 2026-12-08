from symagent.analysis import present_cpsat, present_diff


def test_cpsat_matches_sat_on_present_2_rounds():
    cpsat = present_cpsat.search(2, objective="weight", timeout=30)
    sat = present_diff.search(2, objective="weight", timeout=30)
    assert cpsat.status == "optimal"
    assert sat.status == "optimal"
    assert abs(cpsat.probability_log2 - sat.probability_log2) < 1e-9
    assert cpsat.active_sboxes == sat.active_sboxes
    assert len(cpsat.trail) == 2


def test_cpsat_trail_is_independently_verified():
    result = present_cpsat.search(2, objective="active", timeout=30)
    assert result.status == "optimal"
    verification = present_diff.verify_trail(result.trail)
    assert verification["ok"] is True
    assert abs(verification["probability_log2"] - result.probability_log2) < 1e-9
