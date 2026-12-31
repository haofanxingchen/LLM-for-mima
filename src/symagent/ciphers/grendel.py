"""Reference implementation of Grendel (Szepieniec, IACR ePrint 2021/164).

Arithmetization-oriented ZK/SNARK permutation over prime field F_p using the Legendre
symbol S-box S(x) = x^d * chi(x) mod p (where chi(x) = x^((p-1)/2) mod p in {-1, 0, +1})
followed by a 3x3 Cauchy MDS matrix and round constants.

Over the Goldilocks prime p = 2^64 - 2^32 + 1 (p == 1 mod 4) with odd d = 7 coprime to p-1:
  chi(S(x)) == chi(x) for every x in F_p, giving exact invertibility:
  S^{-1}(y) = (y * chi(y))^{d^{-1} mod (p-1)} mod p.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1  # p == 1 (mod 4)
D_EXP = 7  # smallest odd exponent coprime to p - 1 = 2^32 * (2^32 - 1)
D_INV = pow(D_EXP, -1, GOLDILOCKS_P - 1)
N_ROUNDS = 12

# 3x3 Cauchy MDS matrix M[i][j] = 1 / (x_i + y_j) mod p with x=(0,1,2), y=(3,4,5)
def _build_cauchy_mds3(p: int = GOLDILOCKS_P) -> Tuple[List[List[int]], List[List[int]]]:
    xs = [0, 1, 2]
    ys = [3, 4, 5]
    m = [[pow((xs[i] + ys[j]) % p, -1, p) for j in range(3)] for i in range(3)]
    # Exact Gauss-Jordan inverse over F_p
    aug = [m[i][:] + [1 if i == j else 0 for j in range(3)] for i in range(3)]
    for col in range(3):
        inv_piv = pow(aug[col][col], -1, p)
        aug[col] = [(v * inv_piv) % p for v in aug[col]]
        for r in range(3):
            if r != col:
                f = aug[r][col]
                aug[r] = [(aug[r][c] - f * aug[col][c]) % p for c in range(6)]
    inv = [row[3:] for row in aug]
    return m, inv


_MDS3, _INV_MDS3 = _build_cauchy_mds3()
_RC: List[Tuple[int, int, int]] = [
    (
        ((0x6A09E667F3BCC908 * (r * 3 + 1)) ^ 0xBB67AE8584CAA73B) % GOLDILOCKS_P,
        ((0x6A09E667F3BCC908 * (r * 3 + 2)) ^ 0x3C6EF372FE94F82B) % GOLDILOCKS_P,
        ((0x6A09E667F3BCC908 * (r * 3 + 3)) ^ 0xA54FF53A5F1D36F1) % GOLDILOCKS_P,
    )
    for r in range(N_ROUNDS)
]


def legendre_symbol(x: int, p: int = GOLDILOCKS_P) -> int:
    x %= p
    if x == 0:
        return 0
    v = pow(x, (p - 1) >> 1, p)
    return 1 if v == 1 else -1


def grendel_sbox(x: int, p: int = GOLDILOCKS_P) -> int:
    x %= p
    if x == 0:
        return 0
    chi = legendre_symbol(x, p)
    return (pow(x, D_EXP, p) * (1 if chi == 1 else (p - 1))) % p


def grendel_sbox_inv(y: int, p: int = GOLDILOCKS_P) -> int:
    y %= p
    if y == 0:
        return 0
    chi = legendre_symbol(y, p)
    base = (y * (1 if chi == 1 else (p - 1))) % p
    return pow(base, D_INV, p)


def _mat_vec(mat: List[List[int]], v: Tuple[int, int, int], p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    return (
        (mat[0][0] * v[0] + mat[0][1] * v[1] + mat[0][2] * v[2]) % p,
        (mat[1][0] * v[0] + mat[1][1] * v[1] + mat[1][2] * v[2]) % p,
        (mat[2][0] * v[0] + mat[2][1] * v[1] + mat[2][2] * v[2]) % p,
    )


def grendel_permute(state: Tuple[int, int, int], rounds: int = N_ROUNDS, p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    s = (state[0] % p, state[1] % p, state[2] % p)
    for r in range(rounds):
        s = (grendel_sbox(s[0], p), grendel_sbox(s[1], p), grendel_sbox(s[2], p))
        s = _mat_vec(_MDS3, s, p)
        rc = _RC[r % len(_RC)]
        s = ((s[0] + rc[0]) % p, (s[1] + rc[1]) % p, (s[2] + rc[2]) % p)
    return s


def grendel_permute_inv(state: Tuple[int, int, int], rounds: int = N_ROUNDS, p: int = GOLDILOCKS_P) -> Tuple[int, int, int]:
    s = (state[0] % p, state[1] % p, state[2] % p)
    for r in range(rounds - 1, -1, -1):
        rc = _RC[r % len(_RC)]
        s = ((s[0] - rc[0]) % p, (s[1] - rc[1]) % p, (s[2] - rc[2]) % p)
        s = _mat_vec(_INV_MDS3, s, p)
        s = (grendel_sbox_inv(s[0], p), grendel_sbox_inv(s[1], p), grendel_sbox_inv(s[2], p))
    return s


class GrendelPermutation:
    """Grendel-Goldilocks-t3 Legendre-symbol ZK permutation (24B state, 12 rounds)."""

    block_bytes = 24
    rounds = N_ROUNDS

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.key = bytes(key or b"")
        self.variant = variant or "Grendel-Goldilocks-t3"

    def _key_words(self) -> Tuple[int, int, int]:
        if not self.key:
            return (0, 0, 0)
        pad = (self.key + bytes(24))[:24]
        a, b, c = struct.unpack("<3Q", pad)
        return (a % GOLDILOCKS_P, b % GOLDILOCKS_P, c % GOLDILOCKS_P)

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 24:
            raise ValueError("Grendel-Goldilocks-t3 block must be 24 bytes (3 x 64-bit elements)")
        s = struct.unpack("<3Q", block)
        k = self._key_words()
        st = ((s[0] + k[0]) % GOLDILOCKS_P, (s[1] + k[1]) % GOLDILOCKS_P, (s[2] + k[2]) % GOLDILOCKS_P)
        out = grendel_permute(st, rounds=self.rounds if rounds is None else rounds)
        out = ((out[0] + k[0]) % GOLDILOCKS_P, (out[1] + k[1]) % GOLDILOCKS_P, (out[2] + k[2]) % GOLDILOCKS_P)
        return struct.pack("<3Q", *out)

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 24:
            raise ValueError("Grendel-Goldilocks-t3 block must be 24 bytes (3 x 64-bit elements)")
        s = struct.unpack("<3Q", block)
        k = self._key_words()
        st = ((s[0] - k[0]) % GOLDILOCKS_P, (s[1] - k[1]) % GOLDILOCKS_P, (s[2] - k[2]) % GOLDILOCKS_P)
        out = grendel_permute_inv(st, rounds=self.rounds if rounds is None else rounds)
        out = ((out[0] - k[0]) % GOLDILOCKS_P, (out[1] - k[1]) % GOLDILOCKS_P, (out[2] - k[2]) % GOLDILOCKS_P)
        return struct.pack("<3Q", *out)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["GrendelPermutation", "grendel_sbox", "grendel_sbox_inv", "grendel_permute", "grendel_permute_inv"]
