import random

from symagent.analysis import craft_trail
from symagent.analysis.registry import run_search


def test_craft_mix_inverse_roundtrip():
    random.seed(3)
    for _ in range(50):
        value = random.getrandbits(64)
        assert craft_trail.inv_mix(craft_trail.mix(value)) == value


def test_craft_one_and_two_round_trails_verified():
    for rounds in (1, 2):
        result = craft_trail.search(rounds, timeout=30, workers=4)
        assert result.verified
        assert result.verification["ok"]
        assert result.probability_log2 <= 0


def test_craft_registry_integration():
    data = run_search("craft", "differential", 2, timeout=30)
    assert data["cipher"] == "craft"
    assert data["verified"]
