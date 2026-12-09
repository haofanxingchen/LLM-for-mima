from symagent.analysis import simon_diff


def _rol(x: int, n: int, w: int) -> int:
    mask = (1 << w) - 1
    return ((x << n) | (x >> (w - n))) & mask


def _f(x: int, w: int) -> int:
    return (_rol(x, 1, w) & _rol(x, 8, w)) ^ _rol(x, 2, w)


def test_simon_three_round_characteristic_verifies():
    result = simon_diff.search(3, word_bits=16, timeout=20)
    assert result.status in ("optimal", "feasible")
    assert result.weight > 0
    assert simon_diff.verify_trail(result.trail, 16)["ok"] is True


def test_simon_one_round_weight_matches_bruteforce():
    result = simon_diff.search(1, word_bits=16, timeout=20)
    assert result.status == "optimal"
    entry = result.trail[0]
    w = 16
    dx = int(entry["dx_in"], 16)
    dy = int(entry["dy_in"], 16)
    want = int(entry["dx_out"], 16)
    count = sum(1 for x in range(1 << w) if (dy ^ _f(x, w) ^ _f(x ^ dx, w)) == want)
    assert count / float(1 << w) == 2.0 ** (-result.weight)


def test_simon_verify_rejects_inconsistent_boundary():
    result = simon_diff.search(2, word_bits=16, timeout=20)
    trail = [dict(x) for x in result.trail]
    trail[1]["dy_in"] = "0000"
    assert simon_diff.verify_trail(trail, 16)["ok"] is False
