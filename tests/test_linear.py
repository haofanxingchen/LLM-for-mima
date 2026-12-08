from symagent.analysis import present_linear


def test_present_lat_basic_properties():
    lat = present_linear.LAT
    assert lat[0][0] == 16
    assert all(lat[0][b] == 0 for b in range(1, 16))
    assert all(lat[a][0] == 0 for a in range(1, 16))
    assert max(abs(lat[a][b]) for a in range(16) for b in range(16)) == 16


def test_present_linear_cpsat_is_verified():
    result = present_linear.search(2, objective="weight", timeout=30)
    assert result["status"] == "optimal"
    assert result["verified"] is True
    verification = present_linear.verify_trail(result["trail"])
    assert verification["ok"] is True
    assert abs(verification["correlation_log2"] - result["correlation_log2"]) < 1e-9
