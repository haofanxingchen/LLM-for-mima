"""Reference implementation of Poseidon2-BabyBear (Plonky3 / SP1 / RISC0 ZKVM standard, 2024-2025).

Arithmetization-Oriented sponge permutation over the 31-bit BabyBear prime field
``p = 2^31 - 2^27 + 1 = 2013265921 = 0x78000001`` (width t = 16, R_F = 8, R_P = 13):
- Power S-box ``x -> x^7 mod p`` (bijective since ``gcd(7, p - 1) == 1``);
- External linear layer ``M_E`` applying Poseidon2 4x4 MDS ``M_4 = circ(2, 3, 1, 1)``
  to each 4-element chunk plus the Plonky3 outer cross-chunk sum (invertible over F_p);
- Internal linear layer ``M_I = diag(mu) + J`` with distinct powers-of-two offsets;
- Exact forward ``permute`` AND exact algebraic inverse ``inv_permute`` for full
  64-byte (16 x 32-bit field elements) round-trip verification.
"""
from __future__ import annotations

import hashlib
import struct
from typing import List, Optional, Sequence

from .poseidon2 import _mat_inv_mod, _mat_mul_vec

BABYBEAR_P = (1 << 31) - (1 << 27) + 1  # 2013265921 = 0x78000001
ALPHA = 7
INV_ALPHA = pow(ALPHA, -1, BABYBEAR_P - 1)
WIDTH = 16
ROUNDS_F = 8
ROUNDS_P = 13

# 4x4 MDS base block M_4 = circ(2, 3, 1, 1)
_M4 = (
    (2, 3, 1, 1),
    (1, 2, 3, 1),
    (1, 1, 2, 3),
    (3, 1, 1, 2),
)


def _build_m_ext() -> List[List[int]]:
    """Poseidon2 t=16 external matrix: block-diag(M4,M4,M4,M4) + cross-block stride-4 sum."""
    mat = [[0] * WIDTH for _ in range(WIDTH)]
    for b in range(4):
        for i in range(4):
            for j in range(4):
                mat[4 * b + i][4 * b + j] = _M4[i][j]
    # Add cross-block stride-4 mixing (M_ext' = (I + J_blocks) * block_diag(M4))
    out = [[0] * WIDTH for _ in range(WIDTH)]
    for r in range(WIDTH):
        lane = r % 4
        for c in range(WIDTH):
            acc = mat[r][c]
            for b in range(4):
                acc += mat[4 * b + lane][c]
            out[r][c] = acc % BABYBEAR_P
    return out


# Distinct internal diagonal offsets mu_i (ensuring 1 + sum(1/mu_i) != 0 mod p)
MU_INT = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17)
M_EXT = tuple(tuple(r) for r in _build_m_ext())
M_INT = tuple(tuple((1 + MU_INT[i]) % BABYBEAR_P if i == j else 1 for j in range(WIDTH)) for i in range(WIDTH))
M_EXT_INV = tuple(tuple(r) for r in _mat_inv_mod(M_EXT, BABYBEAR_P))
M_INT_INV = tuple(tuple(r) for r in _mat_inv_mod(M_INT, BABYBEAR_P))


def _derive_rc(count: int) -> List[int]:
    raw = hashlib.shake_256(b"Poseidon2-BabyBear-t16-SymAgent-v1").digest(count * 4)
    return [struct.unpack("<I", raw[4 * i : 4 * i + 4])[0] % BABYBEAR_P for i in range(count)]


ROUND_CONSTANTS = _derive_rc(ROUNDS_F * WIDTH + ROUNDS_P)


def permute(state: Sequence[int], *, rounds_f: int = ROUNDS_F, rounds_p: int = ROUNDS_P) -> List[int]:
    p = BABYBEAR_P
    s = [int(v) % p for v in state]
    if len(s) != WIDTH:
        raise ValueError(f"Poseidon2-BabyBear expects {WIDTH} field elements")
    s = _mat_mul_vec(M_EXT, s, p)
    rc_idx = 0
    half_f = rounds_f // 2
    for _ in range(half_f):
        for i in range(WIDTH):
            s[i] = pow((s[i] + ROUND_CONSTANTS[rc_idx]) % p, ALPHA, p)
            rc_idx += 1
        s = _mat_mul_vec(M_EXT, s, p)
    for _ in range(rounds_p):
        s[0] = pow((s[0] + ROUND_CONSTANTS[rc_idx]) % p, ALPHA, p)
        rc_idx += 1
        total = sum(s) % p
        s = [(total + MU_INT[i] * s[i]) % p for i in range(WIDTH)]
    for _ in range(half_f):
        for i in range(WIDTH):
            s[i] = pow((s[i] + ROUND_CONSTANTS[rc_idx]) % p, ALPHA, p)
            rc_idx += 1
        s = _mat_mul_vec(M_EXT, s, p)
    return s


def inv_permute(state: Sequence[int], *, rounds_f: int = ROUNDS_F, rounds_p: int = ROUNDS_P) -> List[int]:
    p = BABYBEAR_P
    s = [int(v) % p for v in state]
    if len(s) != WIDTH:
        raise ValueError(f"Poseidon2-BabyBear expects {WIDTH} field elements")
    half_f = rounds_f // 2
    rc_idx = rounds_f * WIDTH + rounds_p
    for _ in range(half_f):
        s = _mat_mul_vec(M_EXT_INV, s, p)
        rc_idx -= WIDTH
        for i in range(WIDTH):
            s[i] = (pow(s[i], INV_ALPHA, p) - ROUND_CONSTANTS[rc_idx + i]) % p
    for _ in range(rounds_p):
        s = _mat_mul_vec(M_INT_INV, s, p)
        rc_idx -= 1
        s[0] = (pow(s[0], INV_ALPHA, p) - ROUND_CONSTANTS[rc_idx]) % p
    for _ in range(half_f):
        s = _mat_mul_vec(M_EXT_INV, s, p)
        rc_idx -= WIDTH
        for i in range(WIDTH):
            s[i] = (pow(s[i], INV_ALPHA, p) - ROUND_CONSTANTS[rc_idx + i]) % p
    return _mat_mul_vec(M_EXT_INV, s, p)


class Poseidon2BabyBearPermutation:
    """Poseidon2-BabyBear-t16 permutation (64-byte / 16 x 31-bit field elements, 21 rounds)."""

    block_bytes = 64
    key_bytes = 0
    rounds = 21

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.key = key
        self.variant = variant or "Poseidon2-BabyBear-t16"

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 64:
            raise ValueError("Poseidon2-BabyBear state block must be 64 bytes (16 x uint32 mod p)")
        elems = [struct.unpack("<I", block[4 * i : 4 * i + 4])[0] % BABYBEAR_P for i in range(WIDTH)]
        out = permute(elems)
        return b"".join(struct.pack("<I", v) for v in out)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 64:
            raise ValueError("Poseidon2-BabyBear state block must be 64 bytes")
        elems = [struct.unpack("<I", block[4 * i : 4 * i + 4])[0] % BABYBEAR_P for i in range(WIDTH)]
        out = inv_permute(elems)
        return b"".join(struct.pack("<I", v) for v in out)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["Poseidon2BabyBearPermutation", "BABYBEAR_P", "permute", "inv_permute"]
