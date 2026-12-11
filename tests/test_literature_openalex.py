from symagent import literature


def test_openalex_abstract_reconstruction():
    inverted = {"Deterministic": [0], "differential": [1], "trails": [2]}
    assert literature._openalex_abstract(inverted) == "Deterministic differential trails"
    assert literature._openalex_abstract(None) == ""
    assert literature._openalex_abstract({}) == ""
