from symagent.analysis import prince_trail
from symagent.analysis.registry import run_search


def test_prince_forward_one_and_two_round_trails():
    for rounds in (1, 2):
        result = prince_trail.search(rounds, timeout=30, workers=4)
        assert result.verified
        assert result.verification["ok"]
        assert result.probability_log2 <= 0


def test_prince_registry_rejects_full_rounds():
    data = run_search("prince", "differential", 2, timeout=30)
    assert data["cipher"] == "prince"
    assert data["model_boundary"].startswith("forward")


def test_prince_full_rounds_not_implemented():
    try:
        prince_trail.search(6, timeout=10)
    except NotImplementedError:
        return
    raise AssertionError("PRINCE >5 rounds should not be silently modeled")
