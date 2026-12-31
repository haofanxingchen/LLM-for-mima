import math
import random

import pytest

from symagent import capabilities
from symagent.analysis import spn, spn_ciphers
from symagent.analysis.registry import run_search
from symagent.ciphers import prince, rectangle


def _rectangle_reference(value: int) -> int:
    rows = [(value >> (16 * (3 - b))) & 0xFFFF for b in range(4)]
    rows = rectangle._shift_row(rows)
    return sum(rows[b] << (16 * (3 - b)) for b in range(4))


def _gift128_reference(value: int) -> int:
    from symagent.ciphers import gift_cofb

    words = [(value >> (32 * w)) & 0xFFFFFFFF for w in range(4)]
    row_maps = ((0, 3, 2, 1), (1, 0, 3, 2), (2, 1, 0, 3), (3, 2, 1, 0))
    out = [gift_cofb._rowperm(words[w], *row_maps[w]) for w in range(4)]
    return out[0] | (out[1] << 32) | (out[2] << 64) | (out[3] << 96)


def _spongent88_reference(value: int) -> int:
    from symagent.ciphers import spongent

    perm = spongent.spongent_p_layer_map(88)
    out = 0
    for i in range(88):
        if (value >> i) & 1:
            out |= 1 << perm[i]
    return out


def test_linear_layers_match_reference():
    random.seed(7)
    for name, spec in spn_ciphers.SPECS.items():
        for _ in range(50):
            value = random.getrandbits(spec.block_bits)
            got = spn.apply_linear(spec, value)
            if name == "rectangle":
                want = _rectangle_reference(value)
            elif name == "gift-cofb":
                want = _gift128_reference(value)
            elif name == "spongent":
                want = _spongent88_reference(value)
            elif spec.linear_fn is not None:
                want = spec.linear_fn(value)
            else:
                raise AssertionError(f"missing reference linear layer for {name}")
            assert got == want, name


@pytest.mark.parametrize("name", sorted(spn_ciphers.SPECS))
def test_one_round_matches_ddt_optimum(name):
    spec = spn_ciphers.SPECS[name]
    ddt = spec.ddt
    best = max(max(row) for row in ddt[1:])
    result = spn_ciphers.search(name, 1, timeout=20, workers=4)
    assert result.status == "optimal"
    assert result.probability_log2 == pytest.approx(math.log2(best / 16.0))
    assert result.verified
    assert result.verification["ok"]


@pytest.mark.parametrize("name", sorted(spn_ciphers.SPECS))
def test_one_round_linear_matches_lat_optimum(name):
    spec = spn_ciphers.SPECS[name]
    lat = spec.lat
    best = max(abs(lat[u][v]) for u in range(16) for v in range(16) if (u, v) != (0, 0))
    result = spn_ciphers.search_linear(name, 1, timeout=20, workers=4)
    assert result.status == "optimal"
    assert result.probability_log2 == pytest.approx(math.log2(best / 16.0))
    assert result.verified
    assert result.verification["ok"]


def test_two_round_trails_are_verified():
    for name in sorted(spn_ciphers.SPECS):
        spec = spn_ciphers.SPECS[name]
        allowed = ("optimal",) if spec.block_bits <= 64 else ("optimal", "feasible")
        result = spn_ciphers.search(name, 2, timeout=20, workers=4)
        assert result.status in allowed, (name, result.status)
        assert result.verified
        # Note: optimal 2-round trails may legitimately be iterative (input_diff == output_diff)
        assert int(result.input_diff, 16) != 0 and int(result.output_diff, 16) != 0
        assert len(result.trail) == 2
        linear = spn_ciphers.search_linear(name, 2, timeout=20, workers=4)
        assert linear.status in allowed, (name, linear.status)
        assert linear.verified
        assert int(linear.input_diff, 16) != 0 and int(linear.output_diff, 16) != 0
        assert len(linear.trail) == 2


def test_rectangle_one_round_probability_matches_reference():
    result = spn_ciphers.search("rectangle", 1, timeout=20, workers=4)
    diff = int(result.input_diff, 16)
    out = int(result.output_diff, 16)

    def one_round(value):
        rows = [(value >> (16 * (3 - b))) & 0xFFFF for b in range(4)]
        rows = rectangle._shift_row(rectangle._sub_column(rows))
        return sum(rows[b] << (16 * (3 - b)) for b in range(4))

    random.seed(99)
    hits = 0
    samples = 8000
    for _ in range(samples):
        value = random.getrandbits(64)
        if one_round(value) ^ one_round(value ^ diff) == out:
            hits += 1
    assert hits / samples == pytest.approx(2 ** result.probability_log2, abs=0.03)


def test_fixed_endpoints_are_respected():
    first = spn_ciphers.search("rectangle", 1, timeout=20, workers=4)
    fixed = spn.search(
        spn_ciphers.RECTANGLE, 1, timeout=20, workers=4,
        input_diff=int(first.input_diff, 16),
        output_diff=int(first.output_diff, 16),
    )
    assert fixed.verified
    assert fixed.input_diff == first.input_diff
    assert fixed.output_diff == first.output_diff


def test_registry_exposes_generic_spn_ciphers():
    for cipher in ("rectangle", "skinny", "led", "midori"):
        for method in ("differential", "linear"):
            data = run_search(cipher, method, 2, timeout=20, workers=4)
            assert data["status"] == "optimal"
            assert data["verified"]
            assert data["verification"]["ok"]


def test_capability_matrix_includes_generic_spn_ciphers():
    rows = capabilities.matrix()
    implemented = {
        (row["cipher"], row["method"])
        for row in rows
        if str(row["status"]).startswith("implemented")
    }
    for cipher in ("rectangle", "skinny", "led", "midori"):
        assert (cipher, "differential") in implemented
        assert (cipher, "linear") in implemented
