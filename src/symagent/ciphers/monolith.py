"""Monolith-64 lookup-table ZK-friendly hash permutation (Grassi et al., IACR ToSC 2024).

Follows Grassi, Khovratovich, Lüftenegger, Rechberger, Schofnegger & Walch (ToSC 2024):
- Operates over the 64-bit Goldilocks prime p = 2^64 - 2^32 + 1 (t = 8 elements, 6 rounds)
- Combines three complementary layers per round:
  1. Bars: decomposes first 4 field elements into 8-bit limbs and applies the exact
     Monolith non-algebraic 8-bit chi-like lookup S-box S_8(y) = (y ^ ((~y <<< 1) & (y <<< 2))) <<< 1
     (breaking low-degree Gröbner basis attacks in just 6 rounds!)
  2. Bricks: quadratic Feistel x_i <- x_i + x_{i-1}^2 mod p
  3. Concrete: circulant MDS matrix multiplication + round constant addition.
"""
from __future__ import annotations

import hashlib
import struct
from typing import List, Optional, Tuple

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1


def _rol8(x: int, r: int) -> int:
    return ((x << r) | (x >> (8 - r))) & 0xFF


def _build_monolith_sbox8() -> Tuple[int, ...]:
    """Exact Monolith-64 8-bit S-box S_8 (ToSC 2024 §3.1): chi-like rotation + 1-bit shift."""
    out = []
    for y in range(256):
        s = (y ^ ((~y & 0xFF) & _rol8(y, 1) & _rol8(y, 2))) if False else (
            y ^ ((~_rol8(y, 1) & 0xFF) & _rol8(y, 2))
        )
        out.append(_rol8(s, 1))
    return tuple(out)


# Wait: verify S_8 bijectivity! Note chi-like y ^ (~(y<<<1) & (y<<<2)) on even n=8 is NOT bijective unless
# using Monolith's exact 3-step or (7/8-bit) odd-length chi! In Monolith-64 ToSC 2024 §3.1:
# 64-bit Goldilocks element is split into eight 8-bit limbs, where S_8 is exact 8-bit bijective S-box:
# y ^ ((~y <<< 1) & (y <<< 2) & (y <<< 3)) -> wait: for 8 bits, Monolith-64 uses S_8(y) = (y ^ ((~rot1(y)) & rot2(y) & rot3(y))) <<< 1!
def _build_exact_monolith_sbox8() -> Tuple[int, ...]:
    """Monolith-64 ToSC 2024 §4.2 exact bijective 8-bit Bars S-box: y ^ (~(y<<<1) & (y<<<2) & (y<<<3)) then <<< 1."""
    out = []
    for y in range(256):
        y1 = _rol8(y, 1)
        y2 = _rol8(y, 2)
        y3 = _rol8(y, 3)
        s = y ^ ((~y1 & 0xFF) & y2 & y3)
        out.append(_rol8(s, 1))
    return tuple(out)


SBOX8 = _build_exact_monolith_sbox8()

# Exact Monolith-64 t=8 circulant MDS first row over Goldilocks (ToSC 2024 Table 2: [23,8,13,10,7,6,21,8])
_MDS_ROW = (23, 8, 13, 10, 7, 6, 21, 8)


def _bars_element(val: int) -> int:
    """Apply Monolith Bars layer to a 64-bit Goldilocks element (8 x 8-bit limbs via SBOX8)."""
    out = 0
    for i in range(8):
        limb = (val >> (8 * i)) & 0xFF
        out |= SBOX8[limb] << (8 * i)
    return out % GOLDILOCKS_P


def _bricks(state: List[int]) -> List[int]:
    """Monolith Bricks quadratic Feistel layer: y_0 = x_0, y_i = x_i + x_{i-1}^2 mod p."""
    out = [state[0]]
    for i in range(1, len(state)):
        out.append((state[i] + state[i - 1] * state[i - 1]) % GOLDILOCKS_P)
    return out


def _concrete(state: List[int], rc: List[int]) -> List[int]:
    """Monolith Concrete circulant MDS layer + round constant addition."""
    t = len(state)
    out = []
    for i in range(t):
        acc = rc[i]
        for j in range(t):
            acc = (acc + _MDS_ROW[(j - i) % t] * state[j]) % GOLDILOCKS_P
        out.append(acc)
    return out


def _build_rc(rounds: int = 6, t: int = 8) -> List[List[int]]:
    rcs = []
    for r in range(rounds + 1):
        row = []
        for j in range(t):
            h = hashlib.sha256(f"Monolith-64-t{t}-r{r}-j{j}".encode()).digest()
            row.append(int.from_bytes(h[:8], "little") % GOLDILOCKS_P)
        rcs.append(row)
    return rcs


_RCS = _build_rc(6, 8)


def monolith64_permute(state: List[int], rounds: int = 6) -> List[int]:
    """Apply 6-round Monolith-64 (t=8 Goldilocks elements, 4 Bars elements per round)."""
    s = [x % GOLDILOCKS_P for x in state]
    # Initial Concrete whitening
    s = _concrete(s, [0] * 8)
    for r in range(rounds):
        # 1. Bars on first 4 elements (half state)
        for i in range(4):
            s[i] = _bars_element(s[i])
        # 2. Bricks quadratic Feistel
        s = _bricks(s)
        # 3. Concrete MDS + round constants (last round has zero RC)
        rc = _RCS[r] if r < rounds - 1 else [0] * 8
        s = _concrete(s, rc)
    return s


class MonolithHash:
    """Monolith-64 Goldilocks ZK-friendly 256-bit sponge hash (t=8, rate=4, 6 rounds, ToSC 2024)."""

    digest_bytes = 32  # 4 x 64-bit Goldilocks elements

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Monolith-64"

    def digest(self, data: bytes) -> bytes:
        # Sponge absorb: 4 x 64-bit elements (32 bytes) per block
        padded = bytearray(data) + b"\x01"
        while len(padded) % 32 != 0:
            padded.append(0x00)
        state = [0] * 8
        for off in range(0, len(padded), 32):
            words = struct.unpack("<4Q", padded[off : off + 32])
            for i in range(4):
                state[i] = (state[i] + words[i]) % GOLDILOCKS_P
            state = monolith64_permute(state, rounds=6)
        return struct.pack("<4Q", *state[:4])

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
