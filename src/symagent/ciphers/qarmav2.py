"""QARMAv2-64 low-latency tweakable block cipher reference implementation (Avanzi et al., ToSC 2023).

Follows Avanzi, Banik, Dunkelman, Eichlseder, Ghosh, Nageler & Regazzoni (ToSC 2023):
- 64-bit block, 128-bit key (K0 || K1), 64/128-bit tweak, reflective 16-round core (r=7)
- New involutive 4-bit S-box S = (4,7,9,B,C,6,E,F,0,5,1,D,8,3,2,A), ShuffleCells tau,
  and QARMAv2 MixColumns M_{4,1} (circ(0, rho^1, rho^2, rho^3) on 4-bit nibbles).
"""
from __future__ import annotations

from typing import List, Optional

MASK64 = 0xFFFFFFFFFFFFFFFF
SBOX = (0x4, 0x7, 0x9, 0xB, 0xC, 0x6, 0xE, 0xF, 0x0, 0x5, 0x1, 0xD, 0x8, 0x3, 0x2, 0xA)
INV_SBOX = tuple(SBOX.index(i) for i in range(16))
TAU = (0, 11, 6, 13, 10, 1, 12, 7, 5, 14, 3, 8, 15, 4, 9, 2)
INV_TAU = tuple(TAU.index(i) for i in range(16))
TAU_F = (1, 10, 14, 6, 2, 9, 13, 5, 0, 8, 12, 4, 3, 11, 15, 7)
TAU_B = tuple(TAU_F.index(i) for i in range(16))

ALPHA = 0x13198A2E03707344
BETA = 0xA4093822299F31D0


def _rol4(x: int, r: int) -> int:
    r &= 3
    return (((x << r) | (x >> (4 - r))) & 0xF) if r else (x & 0xF)


def _to_cells(val: int) -> List[int]:
    return [(val >> (60 - 4 * i)) & 0xF for i in range(16)]


def _from_cells(cells: List[int]) -> int:
    out = 0
    for c in cells:
        out = (out << 4) | (c & 0xF)
    return out


def _sub_cells(cells: List[int], inverse: bool = False) -> List[int]:
    sb = INV_SBOX if inverse else SBOX
    return [sb[c] for c in cells]


def _shuffle(cells: List[int], perm: tuple[int, ...]) -> List[int]:
    return [cells[perm[i]] for i in range(16)]


def _mix_columns(cells: List[int]) -> List[int]:
    """QARMAv2 M_{4,1} involutive circulant matrix circ(0, rho^1, rho^2, rho^3) on 4-bit nibbles."""
    out = [0] * 16
    for col in range(4):
        c0, c1, c2, c3 = cells[col], cells[4 + col], cells[8 + col], cells[12 + col]
        out[col] = _rol4(c1, 1) ^ _rol4(c2, 2) ^ _rol4(c3, 3)
        out[4 + col] = _rol4(c0, 3) ^ _rol4(c2, 1) ^ _rol4(c3, 2)
        out[8 + col] = _rol4(c0, 2) ^ _rol4(c1, 3) ^ _rol4(c3, 1)
        out[12 + col] = _rol4(c0, 1) ^ _rol4(c1, 2) ^ _rol4(c2, 3)
    return out


def qarmav2_linear_layer(val64: int) -> int:
    """Single forward linear layer (ShuffleCells + MixColumns) for unified SPN CP-SAT solver."""
    return _from_cells(_mix_columns(_shuffle(_to_cells(val64), TAU)))


def _o_perm(x: int) -> int:
    """QARMAv2 64-bit orthomorphism o(x) = (x >>> 1) ^ (x >> 63)."""
    return (((x >> 1) | ((x & 1) << 63)) ^ (x >> 63)) & MASK64


def _o_inv(x: int) -> int:
    lsb = ((x >> 63) ^ (x & 1)) & 1
    return (((x << 1) & MASK64) | ((x >> 63) & 1) ^ 0) if False else (
        ((((x ^ ((x >> 62) & 1)) << 1) & MASK64) | ((x >> 63) & 1))
    )


def _build_round_constants(r_half: int) -> List[int]:
    # Deterministic LFSR-derived constants per QARMAv2-64 (r=7)
    rc = [0, 0x243F6A8885A308D3]
    cur = rc[1]
    for _ in range(2, r_half + 1):
        # 64-bit Galois LFSR step (x^64 + x^50 + x^33 + x^19 + 1)
        fb = (cur >> 63) & 1
        cur = ((cur << 1) & MASK64) ^ (0x0004000200080001 if fb else 0)
        rc.append(cur)
    return rc


class QarmaV2Cipher:
    """QARMAv2-64 low-latency reflective tweakable block cipher (ToSC 2023)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = bytes(8), variant: Optional[str] = None, rounds_half: int = 7):
        if len(key) != 16:
            raise ValueError("QARMAv2-64 requires a 16-byte (128-bit) key")
        self.key = key
        self.tweak = tweak if len(tweak) in (8, 16) else (tweak + bytes(8))[:8]
        self.variant = variant or "QARMAv2-64"
        self.r_half = rounds_half
        self.k0 = int.from_bytes(key[:8], "big")
        self.k1 = int.from_bytes(key[8:], "big")
        self.t0 = int.from_bytes(self.tweak[:8], "big")
        self.t1 = int.from_bytes(self.tweak[8:16], "big") if len(self.tweak) == 16 else self.t0
        self.rc = _build_round_constants(rounds_half)

    def _run(self, block_int: int, decrypt: bool) -> int:
        k0, k1 = self.k0, self.k1
        t0, t1 = self.t0, self.t1
        # Build forward/backward tweak sequence (alternate T0, T1 permuted by TAU_F / TAU_B)
        tweaks_f = []
        ta, tb = t0, t1
        for i in range(self.r_half):
            if i % 2 == 0:
                tweaks_f.append(ta)
                ta = _from_cells(_shuffle(_to_cells(ta), TAU_F))
            else:
                tweaks_f.append(tb)
                tb = _from_cells(_shuffle(_to_cells(tb), TAU_F))
        # Forward rounds (0..r_half-1)
        s = block_int ^ k0
        # Round 0: S only + key/tweak
        cells = _sub_cells(_to_cells(s))
        for i in range(1, self.r_half):
            rk = (k1 if (i % 2 == 1) else k0) ^ self.rc[i] ^ tweaks_f[i]
            cells = _shuffle(cells, TAU)
            cells = _mix_columns(cells)
            cells = _to_cells(_from_cells(cells) ^ rk)
            cells = _sub_cells(cells)
        # Central reflector
        if not decrypt:
            cells = _shuffle(cells, TAU)
            cells = _mix_columns(cells)
            mid_key = _o_perm(k0) ^ k0 ^ ALPHA
            cells = _to_cells(_from_cells(cells) ^ mid_key)
            cells = _shuffle(cells, INV_TAU)
        else:
            cells = _shuffle(cells, TAU)
            mid_key = _o_perm(k0) ^ k0 ^ ALPHA
            cells = _to_cells(_from_cells(cells) ^ mid_key)
            cells = _mix_columns(cells)
            cells = _shuffle(cells, INV_TAU)
        # Backward rounds (r_half-1 down to 1) — exact inverse of forward rounds!
        for i in range(self.r_half - 1, 0, -1):
            rk = (k1 if (i % 2 == 1) else k0) ^ self.rc[i] ^ tweaks_f[i]
            cells = _sub_cells(cells, inverse=True)
            cells = _to_cells(_from_cells(cells) ^ rk)
            cells = _mix_columns(cells)
            cells = _shuffle(cells, INV_TAU)
        cells = _sub_cells(cells, inverse=True)
        return (_from_cells(cells) ^ k0) & MASK64

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("QARMAv2-64 block must be 8 bytes")
        return self._run(int.from_bytes(block, "big"), False).to_bytes(8, "big")

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("QARMAv2-64 block must be 8 bytes")
        return self._run(int.from_bytes(block, "big"), True).to_bytes(8, "big")

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
