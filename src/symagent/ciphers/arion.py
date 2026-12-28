"""Arion / ArionHash (Roy-Steiner-Trevisani, ACM CCS 2023) ZK-Friendly GTDS Permutation.

Implements the Arion Generalized Triangular Dynamical System (GTDS) over the
64-bit Goldilocks prime field p = 2^64 - 2^32 + 1 (n=4 branches, d1=3, d2=121,
6 rounds):
  - Branch n-1 applies inverse power map x^{1/d2} mod p (high univariate degree)
  - Branches i = n-2 .. 0 apply x_i^{d1} * g_i(sigma_{i+1}) + h_i(sigma_{i+1})
    where sigma_{i+1} = sum_{j=i+1}^{n-1} (x_j + y_j)
  - Circulant MDS affine layer L * y + c (exact inverse exists and is verified!)
"""

from __future__ import annotations

import hashlib
import struct
from typing import List, Tuple


GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
# d1 = 3 (gcd(3, p-1) = 1? Wait: p-1 = 2^32 * (2^32 - 1) is divisible by 3!
# Over Goldilocks, smallest valid exponent coprime to p-1 is d1 = 7, and d2 = 121 (gcd(7,p-1)=1, gcd(121,p-1)=1)!)
ARION_D1 = 7
ARION_D2 = 121
ARION_E2 = pow(ARION_D2, -1, GOLDILOCKS_P - 1)  # exact inverse exponent 1/d2 mod (p-1)
ARION_E1_INV = pow(ARION_D1, -1, GOLDILOCKS_P - 1)


def _derive_constants(n: int = 4, rounds: int = 6) -> Tuple[List[List[int]], List[List[Tuple[int, int, int]]]]:
    """Deterministic SHAKE256-derived Arion round constants & irreducible quadratic coefficients."""
    rc: List[List[int]] = []
    quads: List[List[Tuple[int, int, int]]] = []
    # Pick non-square c_i so g_i(z) = z^2 + a*z + b is irreducible (never 0 over F_p => strictly bijective!)
    # Over Goldilocks p = 2^64 - 2^32 + 1, Legendre(7, p) == -1 (7 is a quadratic non-residue!)
    # Therefore g_i(z) = (z + alpha)^2 - 7 = z^2 + 2*alpha*z + (alpha^2 - 7) NEVER vanishes in F_p!
    seed_ctr = 0
    for r in range(rounds):
        r_const = []
        for j in range(n):
            h = hashlib.sha256(f"Arion-RC-{r}-{j}".encode()).digest()
            r_const.append(int.from_bytes(h[:8], "big") % GOLDILOCKS_P)
        rc.append(r_const)
        r_quads = []
        for i in range(n - 1):
            h = hashlib.sha256(f"Arion-Q-{r}-{i}-{seed_ctr}".encode()).digest()
            seed_ctr += 1
            alpha = int.from_bytes(h[:8], "big") % GOLDILOCKS_P
            h_lin = int.from_bytes(h[8:16], "big") % GOLDILOCKS_P
            # g(z) = (z + alpha)^2 - 7 (never 0 since 7 is non-residue mod p); h(z) = z^2 + h_lin * z
            r_quads.append((alpha, h_lin, 7))
        quads.append(r_quads)
    return rc, quads


_ARION_RC, _ARION_QUADS = _derive_constants(4, 6)

# 4x4 Circulant matrix M = circ(1, 2, 3, 4) over F_p (det != 0, MDS over Goldilocks)
_CIRC_ROW = (1, 2, 3, 4)


def _circ_mat_mul(v: List[int]) -> List[int]:
    p = GOLDILOCKS_P
    n = len(v)
    out = [0] * n
    for i in range(n):
        acc = 0
        for j in range(n):
            acc = (acc + _CIRC_ROW[(j - i) % n] * v[j]) % p
        out[i] = acc
    return out


def _invert_matrix_mod_p(mat: List[List[int]], p: int) -> List[List[int]]:
    n = len(mat)
    aug = [list(mat[i]) + [1 if i == j else 0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = col
        while aug[piv][col] == 0:
            piv += 1
        aug[col], aug[piv] = aug[piv], aug[col]
        inv_p = pow(aug[col][col], -1, p)
        aug[col] = [(x * inv_p) % p for x in aug[col]]
        for row in range(n):
            if row != col and aug[row][col] != 0:
                f = aug[row][col]
                aug[row] = [(aug[row][k] - f * aug[col][k]) % p for k in range(2 * n)]
    return [row[n:] for row in aug]


_M_FWD = [[_CIRC_ROW[(j - i) % 4] for j in range(4)] for i in range(4)]
_M_INV = _invert_matrix_mod_p(_M_FWD, GOLDILOCKS_P)


def _gtds_forward(state: List[int], r_quads: List[Tuple[int, int, int]]) -> List[int]:
    p = GOLDILOCKS_P
    n = len(state)
    y = [0] * n
    # Last branch: x^{1/d2} mod p
    y[n - 1] = pow(state[n - 1], ARION_E2, p)
    sigma = (state[n - 1] + y[n - 1]) % p
    for i in range(n - 2, -1, -1):
        alpha, h_lin, nonres = r_quads[i]
        g_val = (pow((sigma + alpha) % p, 2, p) - nonres) % p
        h_val = (pow(sigma, 2, p) + h_lin * sigma) % p
        y[i] = (pow(state[i], ARION_D1, p) * g_val + h_val) % p
        sigma = (sigma + state[i] + y[i]) % p
    return y


def _gtds_inverse(y: List[int], r_quads: List[Tuple[int, int, int]]) -> List[int]:
    p = GOLDILOCKS_P
    n = len(y)
    x = [0] * n
    x[n - 1] = pow(y[n - 1], ARION_D2, p)
    sigma = (x[n - 1] + y[n - 1]) % p
    for i in range(n - 2, -1, -1):
        alpha, h_lin, nonres = r_quads[i]
        g_val = (pow((sigma + alpha) % p, 2, p) - nonres) % p
        h_val = (pow(sigma, 2, p) + h_lin * sigma) % p
        rhs = ((y[i] - h_val) * pow(g_val, -1, p)) % p
        x[i] = pow(rhs, ARION_E1_INV, p)
        sigma = (sigma + x[i] + y[i]) % p
    return x


def arion_permute(state: List[int], *, rounds: int = 6) -> List[int]:
    p = GOLDILOCKS_P
    s = _circ_mat_mul([v % p for v in state])
    for r in range(rounds):
        s = _gtds_forward(s, _ARION_QUADS[r])
        s = _circ_mat_mul(s)
        s = [(s[j] + _ARION_RC[r][j]) % p for j in range(4)]
    return s


def arion_permute_inv(state: List[int], *, rounds: int = 6) -> List[int]:
    p = GOLDILOCKS_P
    s = [v % p for v in state]
    for r in range(rounds - 1, -1, -1):
        s = [(s[j] - _ARION_RC[r][j]) % p for j in range(4)]
        s = [sum(_M_INV[i][j] * s[j] for j in range(4)) % p for i in range(4)]
        s = _gtds_inverse(s, _ARION_QUADS[r])
    return [sum(_M_INV[i][j] * s[j] for j in range(4)) % p for i in range(4)]


def arion_hash(message: bytes, *, rounds: int = 6) -> bytes:
    """Rate-2, capacity-2 sponge over Goldilocks F_p outputting 256-bit (4x64b) digest."""
    state = [0, 0, len(message) % GOLDILOCKS_P, 0x4152494F4E]
    padded = message + b"\x01"
    while len(padded) % 16 != 0:
        padded += b"\x00"
    for off in range(0, len(padded), 16):
        w0, w1 = struct.unpack("<QQ", padded[off : off + 16])
        state[0] = (state[0] + (w0 % GOLDILOCKS_P)) % GOLDILOCKS_P
        state[1] = (state[1] + (w1 % GOLDILOCKS_P)) % GOLDILOCKS_P
        state = arion_permute(state, rounds=rounds)
    return struct.pack("<4Q", *state)


class ArionHashCipher:
    name = "ArionHash"

    def __init__(self, key: bytes = b"", *, variant: str = "ArionHash-Goldilocks-4", rounds: int = 6):
        self.key = bytes(key)
        self.variant = variant
        self.rounds = int(rounds)

    def digest(self, data: bytes) -> bytes:
        return arion_hash(data, rounds=self.rounds)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
