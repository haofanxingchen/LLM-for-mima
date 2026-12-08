from symagent.analysis import present_cpsat


def test_cpsat_fixed_input_output_differences():
    result = present_cpsat.search(
        3,
        objective="weight",
        timeout=30,
        input_diff=0x0000000000090000,
        output_diff=0x0000400400004004,
    )
    assert result.status == "optimal"
    assert result.input_diff == "0000000000090000"
    assert result.output_diff == "0000400400004004"
    assert result.verified is True
