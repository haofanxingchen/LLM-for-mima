import pytest

torch = pytest.importorskip("torch")

from symagent.analysis.gpu_gift import _bits_from_int, _encrypt_bits
from symagent.ciphers.gift import GiftCipher, _from_bits, _to_bits


def test_bitsliced_gift_round_matches_scalar():
    x = 0x0123456789ABCDEF
    bits = _encrypt_bits(_bits_from_int(torch.tensor([x], dtype=torch.int64)), 2)
    got = _from_bits([int(b[0]) for b in bits])
    state = _to_bits(x, 64)
    for _ in range(2):
        GiftCipher._sub(state)
        state = GiftCipher._perm(state)
    expected = _from_bits(state)
    assert got == expected
