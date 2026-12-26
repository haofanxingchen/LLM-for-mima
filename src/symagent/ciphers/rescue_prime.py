"""Rescue-Prime Arithmetization-Oriented (AO) ZK Permutation (Szepieniec et al., 2020).

Alternates forward power-map S-boxes (x^alpha) and inverse power-map S-boxes
(x^{1/alpha}) separated by a 4x4 MDS linear layer and round constants over
the Goldilocks prime field p = 2^64 - 2^32 + 1 (t = 4, 256-bit state).
"""

from __future__ import annotations

import struct
from typing import List, Optional

from .griffin import _mds4, _mds4_inv

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
ALPHA = 7
ALPHA_INV = pow(ALPHA, -1, GOLDILOCKS_P - 1)

_RC = [
    [((0x9E3779B97F4A7C15 * (step * 4 + j + 1)) ^ 0x3C6EF372FE94F82B) % GOLDILOCKS_P for j in range(4)]
    for step in range(24)
]


def rescue_prime_permute(state: List[int], rounds: int = 8, p: int = GOLDILOCKS_P) -> List[int]:
    """Apply Rescue-Prime permutation (each round = x^alpha -> MDS -> RC1 -> x^{1/alpha} -> MDS -> RC2)."""
    s = [x % p for x in state]
    for r in range(rounds):
        # Step 1: forward S-box x^alpha + MDS + RC
        s = [pow(x, ALPHA, p) for x in s]
        s = _mds4(s, p)
        s = [(s[j] + _RC[2 * r][j]) % p for j in range(4)]
        # Step 2: inverse S-box x^{1/alpha} + MDS + RC
        s = [pow(x, ALPHA_INV, p) for x in s]
        s = _mds4(s, p)
        s = [(s[j] + _RC[2 * r + 1][j]) % p for j in range(4)]
    return s


def rescue_prime_permute_inv(state: List[int], rounds: int = 8, p: int = GOLDILOCKS_P) -> List[int]:
    """Exact inverse of Rescue-Prime permutation."""
    s = [x % p for x in state]
    for r in range(rounds - 1, -1, -1):
        s = [(s[j] - _RC[2 * r + 1][j]) % p for j in range(4)]
        s = _mds4_inv(s, p)
        s = [pow(x, ALPHA, p) for x in s]
        s = [(s[j] - _RC[2 * r][j]) % p for j in range(4)]
        s = _mds4_inv(s, p)
        s = [pow(x, ALPHA_INV, p) for x in s]
    return s


class RescuePrimePermutation:
    """Rescue-Prime-Goldilocks-t4 (256-bit state, 8 rounds) ZK/AO permutation."""

    block_bytes = 32
    rounds = 8

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Rescue-Prime-Goldilocks-t4"

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 32:
            raise ValueError("Rescue-Prime-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        return struct.pack("<4Q", *rescue_prime_permute(st, rounds=self.rounds if rounds is None else rounds))

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 32:
            raise ValueError("Rescue-Prime-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        return struct.pack("<4Q", *rescue_prime_permute_inv(st, rounds=self.rounds if rounds is None else rounds))

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
