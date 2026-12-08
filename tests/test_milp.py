from symagent.analysis import present_cpsat, present_milp


def test_milp_matches_cpsat_on_present_2_rounds():
    milp = present_milp.search(2, objective="weight", timeout=30)
    cpsat = present_cpsat.search(2, objective="weight", timeout=30)
    assert milp.status == "optimal"
    assert cpsat.status == "optimal"
    assert abs(milp.probability_log2 - cpsat.probability_log2) < 1e-9
    assert milp.active_sboxes == cpsat.active_sboxes
    assert milp.verified is True
