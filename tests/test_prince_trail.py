from symagent.analysis import prince_trail
from symagent.analysis.registry import run_search


def test_prince_forward_one_and_two_round_trails():
    for rounds in (1, 2):
        result = prince_trail.search(rounds, mode="forward", timeout=30, workers=4)
        assert result.verified
        assert result.verification["ok"]
        assert result.probability_log2 <= 0


def test_prince_full_layer_sequence():
    layers = prince_trail.full_layers()
    assert len(layers) == 23
    assert sum(1 for layer in layers if layer["kind"] == "s") == 12
    assert sum(1 for layer in layers if layer["kind"] == "l") == 11


def test_prince_registry_forward_mode():
    data = run_search("prince", "differential", 2, mode="forward", timeout=30)
    assert data["cipher"] == "prince"
    assert data["mode"] == "forward"
    assert data["verified"]
