import pytest

from symagent.analysis import aes_active
from symagent.analysis.registry import run_search


def test_aes_wide_trail_thresholds():
    expected = {1: 1, 2: 5, 3: 9, 4: 25, 5: 26}
    for rounds, value in expected.items():
        result = aes_active.search(rounds, timeout=20, workers=4)
        assert result.status == "optimal"
        assert result.active_sboxes == value
        assert result.verified
        assert result.verification["ok"]


def test_aes_active_registry_integration():
    data = run_search("aes", "differential", 4, timeout=20, workers=4)
    assert data["status"] == "optimal"
    assert data["active_sboxes"] == 25
    assert data["kind"] == "active-sbox"
    assert data["verified"]
    assert data["verification"]["ok"]


def test_aes_active_verifier_rejects_branch_violation():
    result = aes_active.search(2, timeout=20, workers=4)
    trail = [dict(entry) for entry in result.trail]
    trail[0]["columns"] = [dict(col) for col in trail[0]["columns"]]
    trail[0]["columns"][0]["active_out"] = 1
    check = aes_active.verify_trail(trail, 2)
    assert not check["ok"]


def test_aes_active_fixed_input_is_feasible():
    base = aes_active.search(2, timeout=20, workers=4)
    fixed = aes_active.search(
        2, timeout=20, workers=4,
        input_diff=int(base.input_diff, 16),
    )
    assert fixed.status == "optimal"
    assert fixed.verified
