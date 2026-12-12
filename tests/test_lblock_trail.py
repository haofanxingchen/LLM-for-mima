import math
import random

import pytest

from symagent.analysis import lblock_trail
from symagent.analysis.registry import run_search
from symagent.ciphers import lblock


def test_one_round_lblock_matches_ddt_lat_optima():
    diff = lblock_trail.search(1, timeout=20, workers=4)
    assert diff.status == "optimal"
    assert diff.probability_log2 == pytest.approx(math.log2(4 / 16.0))
    assert diff.verified

    linear = lblock_trail.search_linear(1, timeout=20, workers=4)
    assert linear.status == "optimal"
    assert linear.probability_log2 == pytest.approx(math.log2(8 / 16.0))
    assert linear.verified


def test_lblock_two_round_trails_and_verifier():
    diff = lblock_trail.search(2, timeout=20, workers=4)
    assert diff.status == "optimal"
    assert diff.verified
    assert diff.verification["ok"]
    assert diff.active_sboxes >= 1

    linear = lblock_trail.search_linear(2, timeout=20, workers=4)
    assert linear.status == "optimal"
    assert linear.verified
    assert linear.verification["ok"]
    assert linear.active_sboxes >= 1


def test_lblock_registry_integration():
    for method in ("differential", "linear"):
        data = run_search("lblock", method, 2, timeout=20, workers=4)
        assert data["status"] == "optimal"
        assert data["verified"]
        assert data["verification"]["ok"]


def test_lblock_one_round_probability_matches_reference():
    result = lblock_trail.search(1, timeout=20, workers=4)
    diff = int(result.input_diff, 16)
    out = int(result.output_diff, 16)
    left, right = (diff >> 32) & 0xFFFFFFFF, diff & 0xFFFFFFFF
    random.seed(123)
    hits = 0
    samples = 8000
    for _ in range(samples):
        l = random.getrandbits(32)
        r = random.getrandbits(32)
        nl = lblock._f(l, 0) ^ lblock._rol32(r, 8)
        nr = l
        nl2 = lblock._f(l ^ left, 0) ^ lblock._rol32(r ^ right, 8)
        nr2 = l ^ left
        if (((nr ^ nr2) << 32) | (nl ^ nl2)) == out:
            hits += 1
    assert hits / samples == pytest.approx(2 ** result.probability_log2, abs=0.03)


def test_lblock_verifier_rejects_tampered_round():
    result = lblock_trail.search(1, timeout=20, workers=4)
    trail = [dict(entry) for entry in result.trail]
    trail[0]["after_round"] = "0" * 16
    check = lblock_trail.verify_trail("differential", trail, 1)
    assert not check["ok"]
