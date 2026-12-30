"""Reference implementation of Neptune (Grassi, Khovratovich, Lüftenegger, Rechberger, Schofnegger & Walch, ToSC 2022 / ToSC 2025).

Hades-style ZK/STARK permutation over Goldilocks prime field p = 2^64 - 2^32 + 1
with state width t = 4 (256-bit), combining:
- R_F = 6 external full rounds using quadratic Lai-Massey S-boxes S'(x0, x1);
- R_P = 10 internal partial rounds applying x^7 to lane 0 and fast diagonal+all-ones matrix M_I.
"""
from __future__ import annotations

import struct
from typing import List, Optional

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
D_EXP = 7
D_INV = pow(D_EXP, -1, GOLDILOCKS_P - 1)
R_F = 6
R_P = 10
TOTAL_ROUNDS = R_F + R_P

# Quadratic Lai-Massey S-box constant gamma (non-zero in F_p)
_GAMMA = 3
# External MDS matrix M_E = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] (det = 35)
# Internal diagonal+ones matrix M_I = diag(mu) + J where sum(1/mu_i) != -1
_MU = (2, 3, 5, 7)

_RC: List[List[int]] = [
    [((0x6A09E667F3BCC908 * (r * 4 + j + 1)) ^ 0xBB67AE8584CAA73B) % GOLDILOCKS_P for j in range(4)]
    for r in range(TOTAL_ROUNDS)
]


def _s_ext_pair(x0: int, x1: int, p: int = GOLDILOCKS_P) -> tuple[int, int]:
    """Neptune external 2-element quadratic Lai-Massey map (exact bijection over F_p^2)."""
    diff = (x0 - x1) % p
    sq = (diff * diff) % p
    # Exact invertible quadratic Feistel/Lai-Massey:
    # y0 = 2*x0 + x1 + (x0 - x1)^2 + gamma, y1 = x0 + 2*x1 + (x0 - x1)^2  -> y0 - y1 = x0 - x1 + gamma
    y0 = (2 * x0 + x1 + sq + _GAMMA) % p
    y1 = (x0 + 2 * x1 + sq) % p
    return y0, y1


def _s_ext_pair_inv(y0: int, y1: int, p: int = GOLDILOCKS_P) -> tuple[int, int]:
    diff = (y0 - y1 - _GAMMA) % p
    sq = (diff * diff) % p
    # y0 - sq - gamma = 2*x0 + x1; y1 - sq = x0 + 2*x1
    a = (y0 - sq - _GAMMA) % p
    b = (y1 - sq) % p
    inv3 = pow(3, -1, p)
    x0 = ((2 * a - b) * inv3) % p
    x1 = ((2 * b - a) * inv3) % p
    return x0, x1


def _me(s: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    t0, t1, t2, t3 = s
    return [
        (2 * t0 + 3 * t1 + t2 + t3) % p,
        (t0 + 2 * t1 + 3 * t2 + t3) % p,
        (t0 + t1 + 2 * t2 + 3 * t3) % p,
        (3 * t0 + t1 + t2 + 2 * t3) % p,
    ]


def _me_inv(y: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    inv35 = pow(35, -1, p)
    y0, y1, y2, y3 = y
    return [
        ((-4 * y0 + 3 * y1 - 11 * y2 + 17 * y3) * inv35) % p,
        ((17 * y0 - 4 * y1 + 3 * y2 - 11 * y3) * inv35) % p,
        ((-11 * y0 + 17 * y1 - 4 * y2 + 3 * y3) * inv35) % p,
        ((3 * y0 - 11 * y1 + 17 * y2 - 4 * y3) * inv35) % p,
    ]


def _mi(s: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    tot = sum(s) % p
    return [(_MU[i] * s[i] + tot) % p for i in range(4)]


def _mi_inv(y: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    # Sherman-Morrison inverse of (D + 1*1^T): x_i = (y_i - S) / mu_i where S = (sum y_j/mu_j) / (1 + sum 1/mu_j)
    inv_mu = [pow(m, -1, p) for m in _MU]
    denom = (1 + sum(inv_mu)) % p
    num = sum((y[j] * inv_mu[j]) % p for j in range(4)) % p
    s_val = (num * pow(denom, -1, p)) % p
    return [((y[i] - s_val) * inv_mu[i]) % p for i in range(4)]


def neptune_permute(state: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    s = _me([x % p for x in state], p)
    half = R_F // 2
    r_idx = 0
    for _ in range(half):
        a0, a1 = _s_ext_pair(s[0], s[1], p)
        a2, a3 = _s_ext_pair(s[2], s[3], p)
        s = _me([a0, a1, a2, a3], p)
        s = [(s[j] + _RC[r_idx][j]) % p for j in range(4)]
        r_idx += 1
    for _ in range(R_P):
        s[0] = pow(s[0], D_EXP, p)
        s = _mi(s, p)
        s = [(s[j] + _RC[r_idx][j]) % p for j in range(4)]
        r_idx += 1
    for _ in range(half):
        a0, a1 = _s_ext_pair(s[0], s[1], p)
        a2, a3 = _s_ext_pair(s[2], s[3], p)
        s = _me([a0, a1, a2, a3], p)
        s = [(s[j] + _RC[r_idx][j]) % p for j in range(4)]
        r_idx += 1
    return s


def neptune_permute_inv(state: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    s = [x % p for x in state]
    half = R_F // 2
    r_idx = TOTAL_ROUNDS - 1
    for _ in range(half):
        s = [(s[j] - _RC[r_idx][j]) % p for j in range(4)]
        s = _me_inv(s, p)
        a0, a1 = _s_ext_pair_inv(s[0], s[1], p)
        a2, a3 = _s_ext_pair_inv(s[2], s[3], p)
        s = [a0, a1, a2, a3]
        r_idx -= 1
    for _ in range(R_P):
        s = [(s[j] - _RC[r_idx][j]) % p for j in range(4)]
        s = _mi_inv(s, p)
        s[0] = pow(s[0], D_INV, p)
        r_idx -= 1
    for _ in range(half):
        s = [(s[j] - _RC[r_idx][j]) % p for j in range(4)]
        s = _me_inv(s, p)
        a0, a1 = _s_ext_pair_inv(s[0], s[1], p)
        a2, a3 = _s_ext_pair_inv(s[2], s[3], p)
        s = [a0, a1, a2, a3]
        r_idx -= 1
    return _me_inv(s, p)


class NeptunePermutation:
    """Neptune-Goldilocks-t4 (256-bit state, R_F=6 + R_P=10 = 16 rounds) ZK/AO permutation."""

    block_bytes = 32
    rounds = TOTAL_ROUNDS

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Neptune-Goldilocks-t4"

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("Neptune-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        return struct.pack("<4Q", *neptune_permute(st))

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("Neptune-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        return struct.pack("<4Q", *neptune_permute_inv(st))

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["NeptunePermutation", "neptune_permute", "neptune_permute_inv"]
