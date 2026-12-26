"""Kuznyechik (GOST R 34.12-2015 / IETF RFC 7801) 128-bit SPN block cipher.

128-bit block, 256-bit key, 10 rounds (9 full S-L-X rounds + final key whitening),
using an 8-bit nonlinear bijection pi and a 16-byte MDS linear transformation L
over GF(2^8) modulo x^8 + x^7 + x^6 + x + 1 (0x1C3).
"""

from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher

# GOST R 34.12-2015 / RFC 7801 Section 4.1 S-box pi
PI = (
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
    233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
    249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
    5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
    235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
    181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
    21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
    50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
    223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
    224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
    167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
    173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
    7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
    225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
    32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
    89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
)

PI_INV = tuple(PI.index(i) for i in range(256))

L_VEC = (148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0xC3  # x^8 + x^7 + x^6 + x + 1
        b >>= 1
    return res


def _r_step(state: List[int]) -> List[int]:
    acc = 0
    for c, b in zip(L_VEC, state):
        acc ^= _gf_mul(c, b)
    return [acc] + state[:15]


def _r_inv_step(state: List[int]) -> List[int]:
    lead = state[0]
    tail = state[1:]
    acc = lead
    for c, b in zip(L_VEC[:15], tail):
        acc ^= _gf_mul(c, b)
    return tail + [acc]


def _L(state: List[int]) -> List[int]:
    s = list(state)
    for _ in range(16):
        s = _r_step(s)
    return s


def _L_inv(state: List[int]) -> List[int]:
    s = list(state)
    for _ in range(16):
        s = _r_inv_step(s)
    return s


def _S(state: List[int]) -> List[int]:
    return [PI[b] for b in state]


def _S_inv(state: List[int]) -> List[int]:
    return [PI_INV[b] for b in state]


def _xor(a: List[int], b: List[int]) -> List[int]:
    return [x ^ y for x, y in zip(a, b)]


_ROUND_CONSTS = [_L([0] * 15 + [i]) for i in range(1, 33)]


class KuznyechikCipher(BlockCipher):
    """GOST R 34.12-2015 Kuznyechik 128-bit block / 256-bit key SPN cipher."""

    block_bytes = 16
    key_bytes = 32
    rounds = 10

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) != 32:
            raise ValueError("Kuznyechik key must be 32 bytes (256 bits)")
        self.key = key
        self.round_keys = self._expand_key(key)

    @staticmethod
    def _expand_key(key: bytes) -> List[List[int]]:
        k1 = list(key[:16])
        k2 = list(key[16:])
        rks = [k1, k2]
        for pair in range(4):
            a, b = k1, k2
            for j in range(8):
                c = _ROUND_CONSTS[pair * 8 + j]
                a, b = _xor(_L(_S(_xor(a, c))), b), a
            k1, k2 = a, b
            rks.extend([k1, k2])
        return rks

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("Kuznyechik block must be 16 bytes")
        r = 9 if rounds is None else max(1, min(9, rounds - 1))
        state = list(block)
        for i in range(r):
            state = _L(_S(_xor(state, self.round_keys[i])))
        state = _xor(state, self.round_keys[r])
        return bytes(state)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != self.block_bytes:
            raise ValueError("Kuznyechik block must be 16 bytes")
        r = 9 if rounds is None else max(1, min(9, rounds - 1))
        state = _xor(list(block), self.round_keys[r])
        for i in range(r - 1, -1, -1):
            state = _xor(_S_inv(_L_inv(state)), self.round_keys[i])
        return bytes(state)
