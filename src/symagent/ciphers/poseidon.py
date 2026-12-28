"""Poseidon original HADES ZK-friendly arithmetic permutation (Grassi et al., USENIX Security 2021).

Implements the original Poseidon HADES permutation over the 64-bit Goldilocks prime
p = 2^64 - 2^32 + 1 (t = 3 state elements, alpha = 7, R_F = 8 full rounds, R_P = 22
partial rounds, exact Cauchy MDS linear layer M_{i,j} = 1 / (x_i + y_j) mod p).
Distinct from Poseidon2 (which replaces the internal dense MDS with a diagonal+1 matrix).
"""
from __future__ import annotations

import hashlib
import struct
from typing import List, Optional

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1


def _cauchy_mds(t: int, p: int) -> List[List[int]]:
    xs = list(range(t))
    ys = list(range(t, 2 * t))
    return [[pow((xs[i] + ys[j]) % p, -1, p) for j in range(t)] for i in range(t)]


def _round_constants(t: int, total_rounds: int, p: int) -> List[List[int]]:
    out = []
    for r in range(total_rounds):
        row = []
        for j in range(t):
            h = hashlib.sha256(f"POSEIDON-GL64-t{t}-r{r}-j{j}".encode()).digest()
            row.append(int.from_bytes(h[:8], "little") % p)
        out.append(row)
    return out


_MDS3 = _cauchy_mds(3, GOLDILOCKS_P)
_RC3 = _round_constants(3, 30, GOLDILOCKS_P)


def poseidon_permute(state: List[int], *, p: int = GOLDILOCKS_P, alpha: int = 7,
                     rf: int = 8, rp: int = 22) -> List[int]:
    """Apply original Poseidon HADES permutation over F_p (full MDS on every round)."""
    t = len(state)
    mds = _MDS3 if (t == 3 and p == GOLDILOCKS_P) else _cauchy_mds(t, p)
    rcs = _RC3 if (t == 3 and p == GOLDILOCKS_P and rf + rp == 30) else _round_constants(t, rf + rp, p)
    s = [x % p for x in state]
    half = rf // 2
    r_idx = 0

    def _mds_mul(vec: List[int]) -> List[int]:
        return [sum(mds[i][j] * vec[j] for j in range(t)) % p for i in range(t)]

    # First R_F / 2 full rounds
    for _ in range(half):
        s = [pow((s[j] + rcs[r_idx][j]) % p, alpha, p) for j in range(t)]
        s = _mds_mul(s)
        r_idx += 1
    # R_P partial rounds (S-box only on element 0, still multiplied by dense MDS M!)
    for _ in range(rp):
        s = [(s[j] + rcs[r_idx][j]) % p for j in range(t)]
        s[0] = pow(s[0], alpha, p)
        s = _mds_mul(s)
        r_idx += 1
    # Final R_F / 2 full rounds
    for _ in range(half):
        s = [pow((s[j] + rcs[r_idx][j]) % p, alpha, p) for j in range(t)]
        s = _mds_mul(s)
        r_idx += 1
    return s


class PoseidonPermutation:
    """Original Poseidon-Goldilocks (t=3, alpha=7, R_F=8, R_P=22) HADES permutation."""

    block_bytes = 24  # 3 x 64-bit Goldilocks field elements

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Poseidon-Goldilocks-t3"
        self.p = GOLDILOCKS_P
        self.t = 3
        self.alpha = 7
        self.rf = 8
        self.rp = 22

    def permute_bytes(self, data: bytes) -> bytes:
        blk = data[:24].ljust(24, b"\x00")
        st = [w % self.p for w in struct.unpack("<3Q", blk)]
        out = poseidon_permute(st, p=self.p, alpha=self.alpha, rf=self.rf, rp=self.rp)
        return struct.pack("<3Q", *out)

    def digest(self, data: bytes) -> bytes:
        return self.permute_bytes(data)

    def digest_hex(self, pt_hex: str) -> str:
        return self.permute_bytes(bytes.fromhex(pt_hex)).hex()
