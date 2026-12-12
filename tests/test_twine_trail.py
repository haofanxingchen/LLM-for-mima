import math
import random

import pytest

from symagent.analysis import twine_trail
from symagent.analysis.registry import run_search
from symagent.ciphers import twine


def test_one_round_twine_matches_ddt_lat_optima():
    diff = twine_trail.search(1, timeout=20, workers=4)
    assert diff.status == "optimal"
    assert diff.probability_log2 == pytest.approx(math.log2(4 / 16.0))
    assert diff.verified

    linear = twine_trail.search_linear(1, timeout=20, workers=4)
    assert linear.status == "optimal"
    assert linear.probability_log2 == pytest.approx(math.log2(8 / 16.0))
    assert linear.verified


def test_twine_two_round_trails_and_verifier():
    diff = twine_trail.search(2, timeout=20, workers=4)
    assert diff.status == "optimal"
    assert diff.verified
    assert diff.verification["ok"]
    assert diff.active_sboxes >= 1

    linear = twine_trail.search_linear(2, timeout=20, workers=4)
    assert linear.status == "optimal"
    assert linear.verified
    assert linear.verification["ok"]
    assert linear.active_sboxes >= 1


def test_twine_fixed_endpoints():
    first = twine_trail.search(1, timeout=20, workers=4)
    fixed = twine_trail.search(
        1, timeout=20, workers=4,
        input_diff=int(first.input_diff, 16),
        output_diff=int(first.output_diff, 16),
    )
    assert fixed.verified
    assert fixed.input_diff == first.input_diff
    assert fixed.output_diff == first.output_diff


def test_twine_registry_integration():
    for method in ("differential", "linear"):
        data = run_search("twine", method, 2, timeout=20, workers=4)
        assert data["status"] == "optimal"
        assert data["verified"]
        assert data["verification"]["ok"]


def test_twine_one_round_probability_matches_reference():
    result = twine_trail.search(1, timeout=20, workers=4)
    diff = int(result.input_diff, 16)
    out = int(result.output_diff, 16)

    def one_round(value):
        x = [(value >> (4 * (15 - i))) & 0xF for i in range(16)]
        for j in range(8):
            x[2 * j + 1] ^= twine.SBOX[x[2 * j]]
        x = [x[twine.SHUF.index(h)] for h in range(16)]
        return sum(v << (4 * (15 - i)) for i, v in enumerate(x))

    random.seed(321)
    hits = 0
    samples = 8000
    for _ in range(samples):
        value = random.getrandbits(64)
        if one_round(value) ^ one_round(value ^ diff) == out:
            hits += 1
    assert hits / samples == pytest.approx(2 ** result.probability_log2, abs=0.03)


def test_twine_verifier_rejects_bad_permutation():
    result = twine_trail.search(1, timeout=20, workers=4)
    trail = [dict(entry) for entry in result.trail]
    trail[0]["after_perm"] = "0" * 16
    check = twine_trail.verify_trail("differential", trail, 1)
    assert not check["ok"]
