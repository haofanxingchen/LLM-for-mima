import random

from symagent.analysis import xoodoo_trail
from symagent.analysis.registry import run_search


def test_xoodoo_linear_is_gf2_linear():
    random.seed(7)
    for _ in range(10):
        a = random.getrandbits(384)
        b = random.getrandbits(384)
        assert xoodoo_trail.linear(a ^ b) == (xoodoo_trail.linear(a) ^ xoodoo_trail.linear(b))


def test_xoodoo_one_round_trail_verified():
    result = xoodoo_trail.search(1, timeout=60, workers=4)
    assert result.status == "optimal"
    assert result.verified
    assert result.verification["ok"]


def test_xoodoo_registry_integration():
    data = run_search("xoodoo", "differential", 1, timeout=60)
    assert data["cipher"] == "xoodoo"
    assert data["verified"]
