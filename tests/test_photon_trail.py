import random

from symagent.analysis import photon_trail
from symagent.analysis.registry import run_search


def test_photon_linear_is_gf2_linear():
    random.seed(5)
    for _ in range(20):
        a = random.getrandbits(144)
        b = random.getrandbits(144)
        assert photon_trail.linear(a ^ b) == (photon_trail.linear(a) ^ photon_trail.linear(b))


def test_photon_one_round_trail_verified():
    result = photon_trail.search(1, timeout=90, workers=8)
    assert result.status == "optimal"
    assert result.verified
    assert result.verification["ok"]


def test_photon_registry_integration():
    data = run_search("photon", "differential", 1, timeout=90)
    assert data["cipher"] == "photon"
    assert data["verified"]
