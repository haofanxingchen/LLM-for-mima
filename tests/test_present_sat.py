from symagent.analysis.present_diff import DDT, differential_uniformity, search, verify_trail


def test_sbox_ddt_properties():
    assert differential_uniformity() == 4
    assert sum(DDT[0]) == 16
    assert DDT[0][0] == 16
    assert all(sum(row) == 16 for row in DDT)


def test_one_round_characteristic():
    res = search(1, objective="weight", timeout=20)
    assert res.status == "optimal"
    assert res.active_sboxes >= 1
    assert res.probability_log2 is not None and res.probability_log2 < 0
    assert verify_trail(res.trail)["ok"] is True


def test_two_round_characteristic():
    res = search(2, objective="weight", timeout=20)
    assert res.status == "optimal"
    assert res.active_sboxes >= 1
    assert verify_trail(res.trail)["ok"] is True


def test_three_round_characteristic():
    res = search(3, objective="weight", timeout=30)
    assert res.status == "optimal"
    assert res.active_sboxes >= 1
    assert verify_trail(res.trail)["ok"] is True
