"""RoadRunneR-64/80 & 64/128 (Baysal & Sahin, LightSec 2015).

Bitsliced 64-bit Feistel lightweight block cipher tailored for 8-bit ATtiny
microcontrollers:
  - 64-bit block, 80-bit (10 rounds) or 128-bit (12 rounds) key
  - Exact LightSec 2015 bitsliced 4-bit S-box S = [0,8,6,13,5,15,7,12,4,14,2,3,9,1,11,10]
  - F-function: 3x (SLK) layers + final S-box layer on 32-bit half-state
    where L(b) = b ^ (b <<< 1) ^ (b <<< 2) on each byte (MDS-like branch-3 diffusion).
"""

from __future__ import annotations

from typing import List, Optional

from .base import BlockCipher

# Official RoadRunneR (LightSec 2015) 4-bit bitsliced S-box (DU=4, NL=4, optimal 4-bit)
SBOX: List[int] = [0, 8, 6, 13, 5, 15, 7, 12, 4, 14, 2, 3, 9, 1, 11, 10]


def _rotl8(b: int, n: int) -> int:
    return ((b << n) | (b >> (8 - n))) & 0xFF


def _s_layer(w: List[int]) -> List[int]:
    """Apply bitsliced 4-bit SBOX across 4 bytes w[0..3] (8 parallel 4-bit columns)."""
    out = [0, 0, 0, 0]
    for bit in range(8):
        x = (
            (((w[0] >> bit) & 1) << 3)
            | (((w[1] >> bit) & 1) << 2)
            | (((w[2] >> bit) & 1) << 1)
            | ((w[3] >> bit) & 1)
        )
        y = SBOX[x]
        out[0] |= ((y >> 3) & 1) << bit
        out[1] |= ((y >> 2) & 1) << bit
        out[2] |= ((y >> 1) & 1) << bit
        out[3] |= (y & 1) << bit
    return out


def _l_layer(w: List[int]) -> List[int]:
    """RoadRunneR byte-wise linear layer L(x) = x ^ (x <<< 1) ^ (x <<< 2)."""
    return [b ^ _rotl8(b, 1) ^ _rotl8(b, 2) for b in w]


def _slk(w: List[int], rk: List[int]) -> List[int]:
    s = _l_layer(_s_layer(w))
    return [a ^ b for a, b in zip(s, rk)]


class RoadRunneRCipher(BlockCipher):
    name = "RoadRunneR"
    block_bytes = 8

    def __init__(self, key: bytes, *, variant: Optional[str] = None):
        if len(key) not in (10, 16):
            raise ValueError("RoadRunneR requires 10-byte (80-bit) or 16-byte (128-bit) key")
        self.key = bytes(key)
        self.key_bytes = len(key)
        self.rounds = 10 if len(key) == 10 else 12
        self.variant = variant or (f"RoadRunneR-64/{len(key) * 8}")
        # Cyclic 4-byte round key stream: 2 whitening keys + 3 subkeys per round
        need_chunks = 2 + 3 * self.rounds
        stream = bytearray()
        klen = len(self.key)
        idx = 0
        while len(stream) < need_chunks * 4:
            stream.append(self.key[idx % klen])
            idx += 1
        self._chunks = [list(stream[4 * i : 4 * (i + 1)]) for i in range(need_chunks)]
        self._wk_in = self._chunks[0]
        self._wk_out = self._chunks[-1]
        self._rks = [self._chunks[1 + 3 * r : 1 + 3 * (r + 1)] for r in range(self.rounds)]

    def _f(self, half: List[int], r: int) -> List[int]:
        rk0, rk1, rk2 = self._rks[r]
        x = _slk(half, rk0)
        x = _slk(x, rk1)
        # Inject round constant (rounds - r) into byte 3 before 3rd SLK
        x[3] ^= (self.rounds - r) & 0xFF
        x = _slk(x, rk2)
        return _s_layer(x)

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 8:
            raise ValueError("RoadRunneR block must be 8 bytes")
        r_cnt = self.rounds if rounds is None else int(rounds)
        left = [a ^ b for a, b in zip(block[:4], self._wk_in)]
        right = list(block[4:])
        for r in range(r_cnt):
            f_out = self._f(left, r)
            new_left = [a ^ b for a, b in zip(right, f_out)]
            right = left
            left = new_left
        # Undo final swap & apply post-whitening key on left half
        left, right = right, left
        left = [a ^ b for a, b in zip(left, self._wk_out)]
        return bytes(left + right)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 8:
            raise ValueError("RoadRunneR block must be 8 bytes")
        r_cnt = self.rounds if rounds is None else int(rounds)
        left = [a ^ b for a, b in zip(block[:4], self._wk_out)]
        right = list(block[4:])
        # Re-enter Feistel reverse order
        left, right = right, left
        for r in range(r_cnt - 1, -1, -1):
            # In forward round r: new_left = old_right ^ F(old_left), new_right = old_left
            old_left = right
            f_out = self._f(old_left, r)
            old_right = [a ^ b for a, b in zip(left, f_out)]
            left, right = old_left, old_right
        left = [a ^ b for a, b in zip(left, self._wk_in)]
        return bytes(left + right)
