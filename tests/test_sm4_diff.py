from symagent.analysis import sm4_diff


def test_sm4_ddt_has_expected_shape():
    assert len(sm4_diff.DDT) == 256
    assert all(len(row) == 256 for row in sm4_diff.DDT)
    assert sum(sm4_diff.DDT[0]) == 256
    assert sm4_diff.DDT[0][0] == 256


def test_sm4_three_round_characteristic_verifies():
    result = sm4_diff.search(3, timeout=20)
    assert result.status in ("optimal", "feasible")
    assert result.input_diff and result.output_diff
    verification = sm4_diff.verify_trail(result.trail)
    assert verification["ok"] is True
    assert verification["probability_log2"] <= 0


def test_sm4_verify_rejects_bad_linear_layer():
    result = sm4_diff.search(2, timeout=20)
    trail = [dict(x) for x in result.trail]
    trail[0]["after_sbox"] = "00000001"
    assert sm4_diff.verify_trail(trail)["ok"] is False


def test_sm4_fixed_endpoints_roundtrip():
    result = sm4_diff.search(1, timeout=20)
    fixed = sm4_diff.search(
        1,
        timeout=20,
        input_diff=int(result.input_diff, 16),
        output_diff=int(result.output_diff, 16),
    )
    assert fixed.status == "optimal"
    assert fixed.input_diff == result.input_diff
    assert fixed.output_diff == result.output_diff
