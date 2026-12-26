"""Reference implementation of LowMC (Albrecht, Rechberger, Schneider, Tiessen, Zohner, EUROCRYPT 2015).

LowMC is the canonical FHE- and MPC-in-the-Head-friendly SPN block cipher with a
partial nonlinear layer of ``m`` parallel 3-bit quadratic S-boxes
``S(a, b, c) = (a ^ bc, a ^ b ^ ac, a ^ b ^ c ^ ab)`` and full-rank GF(2)
affine linear layers + key-schedule matrices.

Parameters implemented (``LowMC-128-128-m10-r20``):
- Block size ``n = 128`` bits, key size ``k = 128`` bits
- Partial S-box layer ``m = 10`` S-boxes (30 active nonlinear bits + 98 identity bits)
- ``r = 20`` rounds
- Deterministic full-rank GF(2) invertible linear matrices ``L_r`` (verified
  invertible via Gauss-Jordan over GF(2)), key matrices ``K_r``, and round
  constants ``C_r`` derived from SHAKE-256 (domain tag ``LowMC-128-m10-r20-SymAgent``).
"""

from __future__ import annotations

import hashlib
from typing import List, Optional, Tuple

from .base import BlockCipher

# Official LowMC 3-bit quadratic S-box (a=bit2, b=bit1, c=bit0):
# S(a,b,c) = (a ^ (b&c), a ^ b ^ (a&c), a ^ b ^ c ^ (a&b))
SBOX3 = (0, 1, 3, 6, 7, 4, 5, 2)
INV_SBOX3 = tuple(SBOX3.index(i) for i in range(8))


def _gf2_mul_mat_vec(rows: List[int], x: int) -> int:
    out = 0
    for i, rmask in enumerate(rows):
        if (rmask & x).bit_count() & 1:
            out |= 1 << i
    return out


def _gf2_invert_matrix(rows: List[int], n: int) -> Optional[List[int]]:
    """Return exact GF(2) inverse matrix (list of row bitmasks) or None if singular."""
    left = list(rows)
    right = [1 << i for i in range(n)]
    for col in range(n):
        piv = -1
        for r in range(col, n):
            if (left[r] >> col) & 1:
                piv = r
                break
        if piv < 0:
            return None
        if piv != col:
            left[col], left[piv] = left[piv], left[col]
            right[col], right[piv] = right[piv], right[col]
        for r in range(n):
            if r != col and ((left[r] >> col) & 1):
                left[r] ^= left[col]
                right[r] ^= right[col]
    return right


class _BitStream:
    def __init__(self, seed: bytes):
        self.seed = seed
        self.counter = 0
        self.buf = b""
        self.pos = 0

    def next_int(self, nbytes: int) -> int:
        if self.pos + nbytes > len(self.buf):
            self.buf = hashlib.shake_256(self.seed + self.counter.to_bytes(4, "little")).digest(65536)
            self.counter += 1
            self.pos = 0
        val = int.from_bytes(self.buf[self.pos:self.pos + nbytes], "little")
        self.pos += nbytes
        return val


def _sample_invertible_lu_gf2(bs: _BitStream, n: int) -> Tuple[List[int], List[int]]:
    """Construct a guaranteed full-rank random n x n GF(2) matrix L*U and its exact inverse in O(n^2) bit-ops."""
    # Lower unit-triangular L and upper unit-triangular U are ALWAYS invertible; M = L * U is full-rank!
    L = [0] * n
    U = [0] * n
    for i in range(n):
        mask_low = (1 << i) - 1
        L[i] = (bs.next_int(16) & mask_low) | (1 << i)
        mask_high = ((1 << n) - 1) ^ ((1 << (i + 1)) - 1)
        U[i] = (bs.next_int(16) & mask_high) | (1 << i)
    # Compute M = L * U: row i of M is XOR of U[k] for all k with bit k set in L[i]
    M = [0] * n
    for i in range(n):
        acc = 0
        li = L[i]
        for k in range(i + 1):
            if (li >> k) & 1:
                acc ^= U[k]
        M[i] = acc
    inv = _gf2_invert_matrix(M, n)
    assert inv is not None
    return M, inv


_CACHE: Optional[Tuple[List[List[int]], List[List[int]], List[List[int]], List[int]]] = None


def _get_params() -> Tuple[List[List[int]], List[List[int]], List[List[int]], List[int]]:
    """Lazily generate and cache deterministic full-rank GF(2) matrices for LowMC-128-m10-r20."""
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    n = 128
    rounds = 20
    bs = _BitStream(b"LowMC-128-m10-r20-SymAgent-v1")
    lin_mats: List[List[int]] = []
    inv_lin_mats: List[List[int]] = []
    key_mats: List[List[int]] = []
    rconsts: List[int] = []

    for _ in range(rounds + 1):
        km, _ = _sample_invertible_lu_gf2(bs, n)
        key_mats.append(km)
    for _ in range(rounds):
        lm, inv = _sample_invertible_lu_gf2(bs, n)
        lin_mats.append(lm)
        inv_lin_mats.append(inv)
        rconsts.append(bs.next_int(16))

    _CACHE = (lin_mats, inv_lin_mats, key_mats, rconsts)
    return _CACHE


def _sbox_layer(state: int, m: int = 10, inverse: bool = False) -> int:
    tbl = INV_SBOX3 if inverse else SBOX3
    out = state & ~((1 << (3 * m)) - 1)  # upper n - 3m bits are identity!
    for i in range(m):
        shift = 3 * i
        cell = (state >> shift) & 0x7
        out |= tbl[cell] << shift
    return out


class LowMcCipher(BlockCipher):
    """LowMC-128-128 (m=10 partial 3-bit S-boxes, 20 rounds) FHE/MPCitH block cipher."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, rounds: int = 20, sboxes: int = 10):
        if len(key) != 16:
            raise ValueError("LowMC-128 requires a 16-byte key")
        self.rounds = min(20, max(1, int(rounds)))
        self.sboxes = int(sboxes)
        self.lin_mats, self.inv_lin_mats, self.key_mats, self.rconsts = _get_params()
        key_int = int.from_bytes(key, "little")
        self.round_keys = [_gf2_mul_mat_vec(km, key_int) for km in self.key_mats[: self.rounds + 1]]

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("LowMC-128 block must be 16 bytes")
        s = int.from_bytes(block, "little") ^ self.round_keys[0]
        for r in range(self.rounds):
            s = _sbox_layer(s, m=self.sboxes, inverse=False)
            s = _gf2_mul_mat_vec(self.lin_mats[r], s)
            s ^= self.rconsts[r] ^ self.round_keys[r + 1]
        return s.to_bytes(16, "little")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("LowMC-128 block must be 16 bytes")
        s = int.from_bytes(block, "little")
        for r in range(self.rounds - 1, -1, -1):
            s ^= self.rconsts[r] ^ self.round_keys[r + 1]
            s = _gf2_mul_mat_vec(self.inv_lin_mats[r], s)
            s = _sbox_layer(s, m=self.sboxes, inverse=True)
        s ^= self.round_keys[0]
        return s.to_bytes(16, "little")
