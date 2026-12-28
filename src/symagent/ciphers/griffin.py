"""Griffin Arithmetization-Oriented (AO) ZK Permutation (Grassi et al., CRYPTO 2023).

Implements Griffin over the Goldilocks prime field p = 2^64 - 2^32 + 1 with
state width t = 4 (256-bit), combining Horst non-linear layer (x^{1/d}, x^d,
and quadratic multipliers) with a 4x4 MDS circulant/linear layer.
"""

from __future__ import annotations

import struct
from typing import List, Optional

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
D_EXP = 7
D_INV = pow(D_EXP, -1, GOLDILOCKS_P - 1)

# Quadratic coefficients (alpha_i, beta_i) chosen with alpha_i^2 - 4*beta_i non-square in F_p
# Fixed from reducible (3, 2) [Delta2 = 1 = 1^2] to spec-compliant irreducible (1, 2) [Delta2 = -7, Legendre = -1].
ALPHA2, BETA2 = 1, 2
ALPHA3, BETA3 = 5, 3

assert pow((ALPHA2 * ALPHA2 - 4 * BETA2) % GOLDILOCKS_P, (GOLDILOCKS_P - 1) // 2, GOLDILOCKS_P) == GOLDILOCKS_P - 1
assert pow((ALPHA3 * ALPHA3 - 4 * BETA3) % GOLDILOCKS_P, (GOLDILOCKS_P - 1) // 2, GOLDILOCKS_P) == GOLDILOCKS_P - 1

# Deterministic round constants (12 rounds x 4 field elements)
_RC = [
    [((0x517CC1B727220A95 * (r * 4 + j + 1)) ^ 0x6A09E667F3BCC908) % GOLDILOCKS_P for j in range(4)]
    for r in range(12)
]


def _mds4(s: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    """Griffin t=4 linear layer M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] (Poseidon2/AES-style MDS)."""
    t0, t1, t2, t3 = s[0], s[1], s[2], s[3]
    return [
        (2 * t0 + 3 * t1 + t2 + t3) % p,
        (t0 + 2 * t1 + 3 * t2 + t3) % p,
        (t0 + t1 + 2 * t2 + 3 * t3) % p,
        (3 * t0 + t1 + t2 + 2 * t3) % p,
    ]


def _mds4_inv(s: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    """Exact inverse of M = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] over F_p (det = 35)."""
    inv35 = pow(35, -1, p)
    y0, y1, y2, y3 = s[0], s[1], s[2], s[3]
    return [
        ((-4 * y0 + 3 * y1 - 11 * y2 + 17 * y3) * inv35) % p,
        ((17 * y0 - 4 * y1 + 3 * y2 - 11 * y3) * inv35) % p,
        ((-11 * y0 + 17 * y1 - 4 * y2 + 3 * y3) * inv35) % p,
        ((3 * y0 - 11 * y1 + 17 * y2 - 4 * y3) * inv35) % p,
    ]


def _horst(s: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    y0 = pow(s[0], D_INV, p)
    y1 = pow(s[1], D_EXP, p)
    l2 = (y0 + y1) % p
    y2 = (s[2] * (l2 * l2 + ALPHA2 * l2 + BETA2)) % p
    l3 = (y0 + 2 * y1 + s[2]) % p
    y3 = (s[3] * (l3 * l3 + ALPHA3 * l3 + BETA3)) % p
    return [y0, y1, y2, y3]


def _horst_inv(y: List[int], p: int = GOLDILOCKS_P) -> List[int]:
    s0 = pow(y[0], D_EXP, p)
    s1 = pow(y[1], D_INV, p)
    l2 = (y[0] + y[1]) % p
    q2 = (l2 * l2 + ALPHA2 * l2 + BETA2) % p
    s2 = (y[2] * pow(q2, -1, p)) % p
    l3 = (y[0] + 2 * y[1] + s2) % p
    q3 = (l3 * l3 + ALPHA3 * l3 + BETA3) % p
    s3 = (y[3] * pow(q3, -1, p)) % p
    return [s0, s1, s2, s3]


def griffin_permute(state: List[int], rounds: int = 12, p: int = GOLDILOCKS_P) -> List[int]:
    s = _mds4([x % p for x in state], p)
    for r in range(rounds):
        s = _horst(s, p)
        s = _mds4(s, p)
        s = [(s[j] + _RC[r][j]) % p for j in range(4)]
    return s


def griffin_permute_inv(state: List[int], rounds: int = 12, p: int = GOLDILOCKS_P) -> List[int]:
    s = [x % p for x in state]
    for r in range(rounds - 1, -1, -1):
        s = [(s[j] - _RC[r][j]) % p for j in range(4)]
        s = _mds4_inv(s, p)
        s = _horst_inv(s, p)
    return _mds4_inv(s, p)


class GriffinPermutation:
    """Griffin-Goldilocks-t4 (256-bit state, 12 rounds) ZK/AO permutation."""

    block_bytes = 32
    rounds = 12

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Griffin-Goldilocks-t4"

    def encrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 32:
            raise ValueError("Griffin-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        return struct.pack("<4Q", *griffin_permute(st, rounds=self.rounds if rounds is None else rounds))

    def decrypt_block(self, block: bytes, rounds: Optional[int] = None) -> bytes:
        if len(block) != 32:
            raise ValueError("Griffin-Goldilocks-t4 state must be 32 bytes")
        st = list(struct.unpack("<4Q", block))
        return struct.pack("<4Q", *griffin_permute_inv(st, rounds=self.rounds if rounds is None else rounds))

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
