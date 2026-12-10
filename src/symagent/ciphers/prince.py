"""Reference implementation of PRINCE (64-bit block, 128-bit key)."""

from __future__ import annotations

from .base import BlockCipher

MASK64 = 0xFFFFFFFFFFFFFFFF
ALPHA = 0xC0AC29B7C97C50DD
RC = [
    0x0000000000000000, 0x13198A2E03707344, 0xA4093822299F31D0,
    0x082EFA98EC4E6C89, 0x452821E638D01377, 0xBE5466CF34E90C6C,
    0x7EF84F78FD955CB1, 0x85840851F1AC43AA, 0xC882D32F25323C54,
    0x64A51195E0E3610D, 0xD3B5A399CA0C2399, 0xC0AC29B7C97C50DD,
]
SBOX = [0xB, 0xF, 0x3, 0x2, 0xA, 0xC, 0x9, 0x1, 0x6, 0x7, 0x8, 0x0, 0xE, 0x5, 0xD, 0x4]
SBOX_INV = [0xB, 0x7, 0x3, 0x2, 0xF, 0xD, 0x8, 0x9, 0xA, 0x6, 0x4, 0x0, 0x5, 0xE, 0xC, 0x1]
M16 = [
    [
        0x0111, 0x2220, 0x4404, 0x8088, 0x1011, 0x0222, 0x4440, 0x8808,
        0x1101, 0x2022, 0x0444, 0x8880, 0x1110, 0x2202, 0x4044, 0x0888,
    ],
    [
        0x1110, 0x2202, 0x4044, 0x0888, 0x0111, 0x2220, 0x4404, 0x8088,
        0x1011, 0x0222, 0x4440, 0x8808, 0x1101, 0x2022, 0x0444, 0x8880,
    ],
]


def _s_layer(x: int, inverse: bool = False) -> int:
    table = SBOX_INV if inverse else SBOX
    out = 0
    for i in range(16):
        out |= table[(x >> (4 * i)) & 0xF] << (4 * i)
    return out


def _mat16(in16: int, mat: list[int]) -> int:
    out = 0
    for i in range(16):
        if (in16 >> i) & 1:
            out ^= mat[i]
    return out


def _m_prime(x: int) -> int:
    c0 = _mat16(x & 0xFFFF, M16[0])
    c1 = _mat16((x >> 16) & 0xFFFF, M16[1])
    c2 = _mat16((x >> 32) & 0xFFFF, M16[1])
    c3 = _mat16((x >> 48) & 0xFFFF, M16[0])
    return c0 | (c1 << 16) | (c2 << 32) | (c3 << 48)


def _shift_rows(x: int, inverse: bool = False) -> int:
    row_mask = 0xF000F000F000F000
    out = x & row_mask
    for i in range(1, 4):
        row = x & (row_mask >> (4 * i))
        shift = i * 16 if inverse else 64 - i * 16
        out |= ((row >> shift) | (row << (64 - shift))) & MASK64
    return out


def _m_layer(x: int) -> int:
    return _shift_rows(_m_prime(x), False)


def _m_inv_layer(x: int) -> int:
    return _m_prime(_shift_rows(x, True))


def _k0_prime(k0: int) -> int:
    return (((k0 >> 1) | (k0 << 63)) & MASK64) ^ (k0 >> 63)


def _core(core_input: int, k1: int) -> int:
    x = core_input ^ k1 ^ RC[0]
    for r in range(1, 6):
        x = _m_layer(_s_layer(x)) ^ k1 ^ RC[r]
    x = _s_inv_layer(_m_prime(_s_layer(x)))
    for r in range(6, 11):
        x = _s_inv_layer(_m_inv_layer(x ^ k1 ^ RC[r]))
    return x ^ k1 ^ RC[11]


def _s_inv_layer(x: int) -> int:
    return _s_layer(x, inverse=True)


def _enc_dec(block: int, key: bytes, decrypt: bool) -> int:
    k0 = int.from_bytes(key[:8], "big")
    k1 = int.from_bytes(key[8:], "big")
    if decrypt:
        k1 ^= ALPHA
        k0, k0_prime = _k0_prime(k0), k0
    else:
        k0_prime = _k0_prime(k0)
    return _core(block ^ k0, k1) ^ k0_prime


class PrinceCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes):
        if len(key) != self.key_bytes:
            raise ValueError("PRINCE requires a 16-byte key")
        self.key = key

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("PRINCE block must be 8 bytes")
        value = _enc_dec(int.from_bytes(block, "big"), self.key, False)
        return value.to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("PRINCE block must be 8 bytes")
        value = _enc_dec(int.from_bytes(block, "big"), self.key, True)
        return value.to_bytes(8, "big")
