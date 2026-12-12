from symagent.analysis import arx_ciphers
from symagent.analysis.registry import run_search


def test_lea_two_round_trail_verified():
    result = arx_ciphers.search_lea(2, beam_width=8, candidates=4)
    assert result.verified
    assert result.probability_log2 <= 0
    assert result.verification["ok"]


def test_cham_two_round_trail_verified():
    result = arx_ciphers.search_cham(2, bits=32, beam_width=8, candidates=4)
    assert result.verified
    assert result.probability_log2 <= 0
    assert result.verification["ok"]


def test_sparx_two_round_trails_verified():
    for words in (4, 8):
        result = arx_ciphers.search_sparx(2, words=words, beam_width=6, candidates=3)
        assert result.verified
        assert result.probability_log2 <= 0
        assert result.verification["ok"]


def test_arx_registry_integration():
    for cipher in ("lea", "cham", "sparx"):
        data = run_search(cipher, "differential", 2, timeout=30)
        assert data["status"] == "heuristic"
        assert data["verified"]
        assert data["verification"]["ok"]
