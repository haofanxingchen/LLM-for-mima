"""Reference implementation of the Poseidon2 Arithmetization-Oriented Permutation.

Follows Grassi, Khovratovich, and Schofnegger (*Poseidon2: A Faster Version of
the Poseidon Hash Function*, AFRICACRYPT 2023 / ePrint 2023/323) on a width-4
state over the 64-bit Goldilocks prime field ``p = 2^64 - 2^32 + 1`` with:
- S-box ``x -> x^7`` (bijective since ``gcd(7, p - 1) == 1``)
- External MDS circulant matrix ``M_4 = circ(2, 3, 1, 1)`` (ePrint 2023/323 Sec 5.1)
- Internal matrix ``M_I = diag(mu_0, mu_1, mu_2, mu_3) + J`` with ``mu = (1, 2, 4, 8)``
  (invertible over ``F_p`` since ``1 + sum(1/mu_i) != 0 mod p``)
- ``R_F = 8`` full rounds (4 initial + 4 final) and ``R_P = 22`` partial rounds
- Deterministic SHAKE-256 derived round constants (domain tag ``Poseidon2-Goldilocks-t4-SymAgent``)
- Exact forward ``permute`` AND exact algebraic inverse ``inv_permute`` (via ``d^{-1} mod (p-1)``
  and exact modular matrix inverses), enabling full block round-trip verification.
"""

from __future__ import annotations

import hashlib
import struct
from typing import List, Optional, Sequence, Tuple

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1  # 0xFFFFFFFF00000001
ALPHA = 7
INV_ALPHA = pow(ALPHA, -1, GOLDILOCKS_P - 1)
WIDTH = 4
ROUNDS_F = 8
ROUNDS_P = 22

# Poseidon2 external 4x4 matrix M_4 = circ(2, 3, 1, 1)
M_EXT = (
    (2, 3, 1, 1),
    (1, 2, 3, 1),
    (1, 1, 2, 3),
    (3, 1, 1, 2),
)
# Internal diagonal offsets mu_i (M_I[i][j] = 1 + mu_i if i == j else 1)
MU_INT = (1, 2, 4, 8)


def _mat_mul_vec(mat: Sequence[Sequence[int]], vec: Sequence[int], p: int) -> List[int]:
    t = len(vec)
    return [sum(mat[i][j] * vec[j] for j in range(t)) % p for i in range(t)]


def _mat_inv_mod(mat: Sequence[Sequence[int]], p: int) -> List[List[int]]:
    """Exact Gauss-Jordan matrix inversion over F_p."""
    n = len(mat)
    aug = [[mat[i][j] % p for j in range(n)] + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = next(r for r in range(col, n) if aug[r][col] != 0)
        aug[col], aug[piv] = aug[piv], aug[col]
        inv_p = pow(aug[col][col], p - 2, p)
        aug[col] = [(v * inv_p) % p for v in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] != 0:
                factor = aug[r][col]
                aug[r] = [(aug[r][c] - factor * aug[col][c]) % p for c in range(2 * n)]
    return [row[n:] for row in aug]


M_INT = tuple(
    tuple((1 + MU_INT[i]) if i == j else 1 for j in range(WIDTH))
    for i in range(WIDTH)
)
M_EXT_INV = tuple(tuple(r) for r in _mat_inv_mod(M_EXT, GOLDILOCKS_P))
M_INT_INV = tuple(tuple(r) for r in _mat_inv_mod(M_INT, GOLDILOCKS_P))


def _derive_round_constants(count: int, p: int = GOLDILOCKS_P) -> List[int]:
    """Deterministic SHAKE-256 derived field constants in ``F_p``."""
    raw = hashlib.shake_256(b"Poseidon2-Goldilocks-t4-SymAgent-v1").digest(count * 8)
    return [struct.unpack("<Q", raw[i * 8:(i + 1) * 8])[0] % p for i in range(count)]


# 4 initial full rounds (4 consts each) + 22 partial rounds (1 const each) + 4 final full rounds (4 consts each) = 54
ROUND_CONSTANTS = _derive_round_constants(ROUNDS_F * WIDTH + ROUNDS_P)


def permute(state: Sequence[int], *, rounds_f: int = ROUNDS_F, rounds_p: int = ROUNDS_P) -> List[int]:
    """Poseidon2 forward permutation over Goldilocks ``F_p^4`` (with initial external M_E per ePrint 2023/323)."""
    p = GOLDILOCKS_P
    s = [int(v) % p for v in state]
    if len(s) != WIDTH:
        raise ValueError(f"Poseidon2-t4 expects {WIDTH} field elements")
    # Initial linear layer M_E (signature Poseidon2 optimization against subspace trails)
    s = _mat_mul_vec(M_EXT, s, p)
    rc_idx = 0
    half_f = rounds_f // 2
    # First R_F / 2 full rounds
    for _ in range(half_f):
        for i in range(WIDTH):
            s[i] = pow((s[i] + ROUND_CONSTANTS[rc_idx]) % p, ALPHA, p)
            rc_idx += 1
        s = _mat_mul_vec(M_EXT, s, p)
    # R_P partial rounds (S-box only on lane 0 + fast diagonal-plus-sum M_I)
    for _ in range(rounds_p):
        s[0] = pow((s[0] + ROUND_CONSTANTS[rc_idx]) % p, ALPHA, p)
        rc_idx += 1
        total = sum(s) % p
        s = [(total + MU_INT[i] * s[i]) % p for i in range(WIDTH)]
    # Final R_F / 2 full rounds
    for _ in range(half_f):
        for i in range(WIDTH):
            s[i] = pow((s[i] + ROUND_CONSTANTS[rc_idx]) % p, ALPHA, p)
            rc_idx += 1
        s = _mat_mul_vec(M_EXT, s, p)
    return s


def inv_permute(state: Sequence[int], *, rounds_f: int = ROUNDS_F, rounds_p: int = ROUNDS_P) -> List[int]:
    """Exact algebraic inverse of ``permute`` over Goldilocks ``F_p^4``."""
    p = GOLDILOCKS_P
    s = [int(v) % p for v in state]
    half_f = rounds_f // 2
    rc_end = half_f * WIDTH + rounds_p + half_f * WIDTH
    rc_idx = rc_end

    # Invert final R_F / 2 full rounds
    for _ in range(half_f):
        s = _mat_mul_vec(M_EXT_INV, s, p)
        rc_idx -= WIDTH
        for i in range(WIDTH):
            s[i] = (pow(s[i], INV_ALPHA, p) - ROUND_CONSTANTS[rc_idx + i]) % p
    # Invert R_P partial rounds
    for _ in range(rounds_p):
        s = _mat_mul_vec(M_INT_INV, s, p)
        rc_idx -= 1
        s[0] = (pow(s[0], INV_ALPHA, p) - ROUND_CONSTANTS[rc_idx]) % p
    # Invert first R_F / 2 full rounds
    for _ in range(half_f):
        s = _mat_mul_vec(M_EXT_INV, s, p)
        rc_idx -= WIDTH
        for i in range(WIDTH):
            s[i] = (pow(s[i], INV_ALPHA, p) - ROUND_CONSTANTS[rc_idx + i]) % p
    # Invert initial M_E
    s = _mat_mul_vec(M_EXT_INV, s, p)
    return s


class Poseidon2Permutation:
    """Block-style permutation adapter (32-byte little-endian state = 4 Goldilocks elements)."""

    block_bytes = 32
    key_bytes = 0

    def __init__(self, key: bytes = b"", nonce: bytes = b"",
                 variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Poseidon2-Goldilocks-t4"

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("Poseidon2-t4 state block must be 32 bytes (4 x 64-bit Goldilocks lanes)")
        elems = [v % GOLDILOCKS_P for v in struct.unpack("<4Q", block)]
        out = permute(elems)
        return struct.pack("<4Q", *out)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("Poseidon2-t4 state block must be 32 bytes")
        elems = [v % GOLDILOCKS_P for v in struct.unpack("<4Q", block)]
        out = inv_permute(elems)
        return struct.pack("<4Q", *out)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ciphertext_hex)).hex()
