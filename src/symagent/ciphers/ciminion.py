"""Reference implementation of Ciminion (Dobraunig, Grassi, Guinet & Kuijsters, EUROCRYPT 2021).

Arithmetization-oriented symmetric primitive based on iterated Toffoli gates
over a large prime field F_p (Goldilocks p = 2^64 - 2^32 + 1, 3-element state).
Each round requires only a single field multiplication (Toffoli gate), achieving
minimal MPC/ZK multiplicative complexity while remaining trivially invertible.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
N_ROUNDS = 14

# Deterministic non-zero round constants (rc0, rc1, rc2, rc3) per round
_RC: List[Tuple[int, int, int, int]] = [
    (
        ((0x9E3779B97F4A7C15 * (r * 4 + 1)) ^ 0x243F6A8885A308D3) % GOLDILOCKS_P,
        ((0x9E3779B97F4A7C15 * (r * 4 + 2)) ^ 0x13198A2E03707344) % GOLDILOCKS_P,
        ((0x9E3779B97F4A7C15 * (r * 4 + 3)) ^ 0xA4093822299F31D0) % GOLDILOCKS_P,
        (((0x9E3779B97F4A7C15 * (r * 4 + 4)) ^ 0x082EFA98EC4E6C89) % (GOLDILOCKS_P - 2)) + 2,
    )
    for r in range(N_ROUNDS)
]


def _f_round(s: Tuple[int, int, int], rc: Tuple[int, int, int, int], p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    """Ciminion f-round: Toffoli gate + 3x3 triangular affine layer + constants."""
    a, b, c = s
    rc0, rc1, rc2, rc3 = rc
    # Toffoli non-linear update on c
    c1 = (c + a * b) % p
    # Invertible linear mixing (x' = c1, y' = b + rc3*c1, z' = a + b + c1) + constants
    na = (c1 + rc0) % p
    nb = (b + rc3 * c1 + rc1) % p
    nc = (a + b + c1 + rc2) % p
    return (na, nb, nc)


def _f_round_inv(s: Tuple[int, int, int], rc: Tuple[int, int, int, int], p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    na, nb, nc = s
    rc0, rc1, rc2, rc3 = rc
    c1 = (na - rc0) % p
    b = (nb - rc1 - rc3 * c1) % p
    a = (nc - rc2 - b - c1) % p
    c = (c1 - a * b) % p
    return (a, b, c)


def ciminion_permute(state: Tuple[int, int, int], rounds: int = N_ROUNDS, p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    s = (state[0] % p, state[1] % p, state[2] % p)
    for r in range(rounds):
        s = _f_round(s, _RC[r], p)
    return s


def ciminion_permute_inv(state: Tuple[int, int, int], rounds: int = N_ROUNDS, p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    s = (state[0] % p, state[1] % p, state[2] % p)
    for r in range(rounds - 1, -1, -1):
        s = _f_round_inv(s, _RC[r], p)
    return s


class CiminionCipher:
    """Ciminion-Goldilocks-t3 (192-bit / 3x64-bit prime-field state, 14 rounds) Toffoli-gate permutation."""

    block_bytes = 24
    rounds = N_ROUNDS

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.key = bytes(key or b"")
        self.variant = variant or "Ciminion-Goldilocks-t3"

    def _key_words(self) -> Tuple[int, int, int]:
        if not self.key:
            return (0, 0, 0)
        padded = (self.key + bytes(24))[:24]
        k0, k1, k2 = struct.unpack("<3Q", padded)
        return (k0 % GOLDILOCKS_P, k1 % GOLDILOCKS_P, k2 % GOLDILOCKS_P)

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 24:
            raise ValueError("Ciminion-Goldilocks-t3 block must be 24 bytes (3 x 64-bit elements)")
        s = struct.unpack("<3Q", block)
        k = self._key_words()
        st = ((s[0] + k[0]) % GOLDILOCKS_P, (s[1] + k[1]) % GOLDILOCKS_P, (s[2] + k[2]) % GOLDILOCKS_P)
        out = ciminion_permute(st, rounds=self.rounds if rounds is None else rounds)
        out = ((out[0] + k[0]) % GOLDILOCKS_P, (out[1] + k[1]) % GOLDILOCKS_P, (out[2] + k[2]) % GOLDILOCKS_P)
        return struct.pack("<3Q", *out)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 24:
            raise ValueError("Ciminion-Goldilocks-t3 block must be 24 bytes (3 x 64-bit elements)")
        s = struct.unpack("<3Q", block)
        k = self._key_words()
        st = ((s[0] - k[0]) % GOLDILOCKS_P, (s[1] - k[1]) % GOLDILOCKS_P, (s[2] - k[2]) % GOLDILOCKS_P)
        out = ciminion_permute_inv(st, rounds=self.rounds if rounds is None else rounds)
        out = ((out[0] - k[0]) % GOLDILOCKS_P, (out[1] - k[1]) % GOLDILOCKS_P, (out[2] - k[2]) % GOLDILOCKS_P)
        return struct.pack("<3Q", *out)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["CiminionCipher", "ciminion_permute", "ciminion_permute_inv"]
