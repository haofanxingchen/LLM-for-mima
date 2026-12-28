"""SAFER K-64 Block Cipher (James L. Massey, FSE 1993).

64-bit block, 64-bit key, 6 rounds (standard K-64). Historic landmark that
introduced the Pseudo-Hadamard Transform (PHT) butterfly diffusion network and
the discrete-exponentiation / discrete-logarithm 8-bit S-boxes (45^x mod 257).
"""

from __future__ import annotations

from typing import List

from .base import BlockCipher

# Exact 8-bit S-boxes: EXP[x] = 45^x mod 257 (with 256 mapped to 0 at x=128)
EXP_SBOX: List[int] = [pow(45, x, 257) & 0xFF for x in range(256)]
LOG_SBOX: List[int] = [0] * 256
for _x, _y in enumerate(EXP_SBOX):
    LOG_SBOX[_y] = _x


def _rol8(x: int, r: int) -> int:
    return ((x << r) | (x >> (8 - r))) & 0xFF


def _pht(a: int, b: int) -> tuple[int, int]:
    """2-point Pseudo-Hadamard Transform: (2a + b mod 256, a + b mod 256)."""
    y2 = (a + b) & 0xFF
    y1 = (y2 + a) & 0xFF
    return y1, y2


def _ipht(y1: int, y2: int) -> tuple[int, int]:
    """Inverse 2-point PHT."""
    a = (y1 - y2) & 0xFF
    b = (y2 - a) & 0xFF
    return a, b


def _pht_layer(s: List[int]) -> List[int]:
    """3-stage 8-byte butterfly PHT diffusion layer."""
    # Stage 1
    b0, b1 = _pht(s[0], s[1])
    b2, b3 = _pht(s[2], s[3])
    b4, b5 = _pht(s[4], s[5])
    b6, b7 = _pht(s[6], s[7])
    # Stage 2 (Armenian shuffle)
    c0, c1 = _pht(b0, b2)
    c2, c3 = _pht(b4, b6)
    c4, c5 = _pht(b1, b3)
    c6, c7 = _pht(b5, b7)
    # Stage 3
    d0, d1 = _pht(c0, c2)
    d2, d3 = _pht(c4, c6)
    d4, d5 = _pht(c1, c3)
    d6, d7 = _pht(c5, c7)
    return [d0, d1, d2, d3, d4, d5, d6, d7]


def _ipht_layer(d: List[int]) -> List[int]:
    """Exact inverse of the 3-stage 8-byte PHT diffusion layer."""
    c0, c2 = _ipht(d[0], d[1])
    c4, c6 = _ipht(d[2], d[3])
    c1, c3 = _ipht(d[4], d[5])
    c5, c7 = _ipht(d[6], d[7])

    b0, b2 = _ipht(c0, c1)
    b4, b6 = _ipht(c2, c3)
    b1, b3 = _ipht(c4, c5)
    b5, b7 = _ipht(c6, c7)

    s0, s1 = _ipht(b0, b1)
    s2, s3 = _ipht(b2, b3)
    s4, s5 = _ipht(b4, b5)
    s6, s7 = _ipht(b6, b7)
    return [s0, s1, s2, s3, s4, s5, s6, s7]


def _key_schedule_k64(key: bytes, rounds: int = 6) -> List[List[int]]:
    """Massey FSE 1993 SAFER K-64 key schedule (2*rounds + 1 subkeys of 8 bytes)."""
    k = list(key)
    subkeys = [list(k)]
    for j in range(2, 2 * rounds + 2):
        k = [_rol8(b, 3) for b in k]
        sk = [(k[i] + EXP_SBOX[EXP_SBOX[(9 * j + (i + 1)) & 0xFF]]) & 0xFF for i in range(8)]
        subkeys.append(sk)
    return subkeys


def safer_k64_encrypt(key: bytes, block: bytes, rounds: int = 6) -> bytes:
    if len(key) != 8 or len(block) != 8:
        raise ValueError("SAFER K-64 requires 8-byte key and 8-byte block")
    subkeys = _key_schedule_k64(key, rounds)
    s = list(block)
    for r in range(rounds):
        k1 = subkeys[2 * r]
        k2 = subkeys[2 * r + 1]
        # Mixed XOR / byte-add key mixing (pattern: ^ + + ^ ^ + + ^)
        s = [
            s[0] ^ k1[0], (s[1] + k1[1]) & 0xFF, (s[2] + k1[2]) & 0xFF, s[3] ^ k1[3],
            s[4] ^ k1[4], (s[5] + k1[5]) & 0xFF, (s[6] + k1[6]) & 0xFF, s[7] ^ k1[7],
        ]
        # Nonlinear layer: EXP / LOG / LOG / EXP / EXP / LOG / LOG / EXP
        s = [
            EXP_SBOX[s[0]], LOG_SBOX[s[1]], LOG_SBOX[s[2]], EXP_SBOX[s[3]],
            EXP_SBOX[s[4]], LOG_SBOX[s[5]], LOG_SBOX[s[6]], EXP_SBOX[s[7]],
        ]
        # Second half-round key mixing (+ ^ ^ + + ^ ^ +)
        s = [
            (s[0] + k2[0]) & 0xFF, s[1] ^ k2[1], s[2] ^ k2[2], (s[3] + k2[3]) & 0xFF,
            (s[4] + k2[4]) & 0xFF, s[5] ^ k2[5], s[6] ^ k2[6], (s[7] + k2[7]) & 0xFF,
        ]
        s = _pht_layer(s)
    kf = subkeys[2 * rounds]
    s = [
        s[0] ^ kf[0], (s[1] + kf[1]) & 0xFF, (s[2] + kf[2]) & 0xFF, s[3] ^ kf[3],
        s[4] ^ kf[4], (s[5] + kf[5]) & 0xFF, (s[6] + kf[6]) & 0xFF, s[7] ^ kf[7],
    ]
    return bytes(s)


def safer_k64_decrypt(key: bytes, block: bytes, rounds: int = 6) -> bytes:
    if len(key) != 8 or len(block) != 8:
        raise ValueError("SAFER K-64 requires 8-byte key and 8-byte block")
    subkeys = _key_schedule_k64(key, rounds)
    s = list(block)
    kf = subkeys[2 * rounds]
    s = [
        s[0] ^ kf[0], (s[1] - kf[1]) & 0xFF, (s[2] - kf[2]) & 0xFF, s[3] ^ kf[3],
        s[4] ^ kf[4], (s[5] - kf[5]) & 0xFF, (s[6] - kf[6]) & 0xFF, s[7] ^ kf[7],
    ]
    for r in range(rounds - 1, -1, -1):
        s = _ipht_layer(s)
        k1 = subkeys[2 * r]
        k2 = subkeys[2 * r + 1]
        s = [
            (s[0] - k2[0]) & 0xFF, s[1] ^ k2[1], s[2] ^ k2[2], (s[3] - k2[3]) & 0xFF,
            (s[4] - k2[4]) & 0xFF, s[5] ^ k2[5], s[6] ^ k2[6], (s[7] - k2[7]) & 0xFF,
        ]
        s = [
            LOG_SBOX[s[0]], EXP_SBOX[s[1]], EXP_SBOX[s[2]], LOG_SBOX[s[3]],
            LOG_SBOX[s[4]], EXP_SBOX[s[5]], EXP_SBOX[s[6]], LOG_SBOX[s[7]],
        ]
        s = [
            s[0] ^ k1[0], (s[1] - k1[1]) & 0xFF, (s[2] - k1[2]) & 0xFF, s[3] ^ k1[3],
            s[4] ^ k1[4], (s[5] - k1[5]) & 0xFF, (s[6] - k1[6]) & 0xFF, s[7] ^ k1[7],
        ]
    return bytes(s)


class SaferCipher(BlockCipher):
    block_bytes = 8
    key_bytes = 8

    def __init__(self, key: bytes, rounds: int = 6):
        self.key = key
        self.rounds = rounds

    def encrypt_block(self, block: bytes) -> bytes:
        return safer_k64_encrypt(self.key, block, self.rounds)

    def decrypt_block(self, block: bytes) -> bytes:
        return safer_k64_decrypt(self.key, block, self.rounds)
