"""KHAZAD 64-bit fully involutive SPN block cipher reference implementation (Barreto & Rijmen, NESSIE 2000).

Designed by Paulo S. L. M. Barreto & Vincent Rijmen (NESSIE Finalist):
- 64-bit block (8 bytes), 128-bit key, 8 rounds
- Fully involutive 8-bit S-box constructed recursively from 4-bit P/Q involutions
- Fully involutive 8x8 Hadamard MDS diffusion matrix over GF(2^8)/(x^8+x^4+x^3+x^2+1, 0x11D)
  with first row [0x01, 0x03, 0x04, 0x05, 0x06, 0x08, 0x0B, 0x07] (branch number = 9!).
"""
from __future__ import annotations

from typing import List, Optional, Tuple

_P_BOX = (0x3, 0xF, 0xE, 0x0, 0x5, 0x4, 0xB, 0xC, 0xD, 0xA, 0x9, 0x6, 0x7, 0x8, 0x2, 0x1)
_Q_BOX = (0x9, 0xE, 0x5, 0x6, 0xA, 0x2, 0x3, 0xC, 0xF, 0x0, 0x4, 0xD, 0x7, 0xB, 0x1, 0x8)


def _build_khazad_sbox() -> Tuple[int, ...]:
    """Construct the exact KHAZAD 8-bit involutive S-box from P and Q 4-bit mini-boxes."""
    table = []
    for x in range(256):
        hi = (x >> 4) & 0xF
        lo = x & 0xF
        # Layer 1: (P(hi), Q(lo))
        a = _P_BOX[hi]
        b = _Q_BOX[lo]
        # Mixing M: swap low 2 bits of a with high 2 bits of b
        c = (a & 0xC) | ((b >> 2) & 0x3)
        d = ((a & 0x3) << 2) | (b & 0x3)
        # Layer 2: (Q(c), P(d))
        e = _Q_BOX[c]
        f = _P_BOX[d]
        # Mixing M again
        g = (e & 0xC) | ((f >> 2) & 0x3)
        h = ((e & 0x3) << 2) | (f & 0x3)
        # Layer 3: (P(g), Q(h))
        y_hi = _P_BOX[g]
        y_lo = _Q_BOX[h]
        table.append((y_hi << 4) | y_lo)
    return tuple(table)


SBOX = _build_khazad_sbox()

# Exact KHAZAD 8x8 Hadamard MDS matrix H = had(1, 3, 4, 5, 6, 8, B, 7) over GF(2^8)/(0x11D)
_H_FIRST_ROW = (0x01, 0x03, 0x04, 0x05, 0x06, 0x08, 0x0B, 0x07)
H_MATRIX = tuple(
    tuple(_H_FIRST_ROW[i ^ j] for j in range(8))
    for i in range(8)
)


def _gf256_mul_11d(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return res


def _theta(state: List[int]) -> List[int]:
    """Apply KHAZAD involutive 8x8 MDS linear diffusion layer theta (branch number 9)."""
    out = [0] * 8
    for i in range(8):
        acc = 0
        row = H_MATRIX[i]
        for j in range(8):
            acc ^= _gf256_mul_11d(row[j], state[j])
        out[i] = acc
    return out


def _gamma(state: List[int]) -> List[int]:
    return [SBOX[b] for b in state]


def _xor8(a: List[int], b: List[int]) -> List[int]:
    return [a[i] ^ b[i] for i in range(8)]


class KhazadCipher:
    """KHAZAD 64-bit / 128-bit key / 8-round fully involutive SPN block cipher (NESSIE)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, variant: Optional[str] = None, rounds: int = 8):
        if len(key) != 16:
            raise ValueError("KHAZAD requires a 16-byte (128-bit) key")
        self.key = key
        self.rounds = rounds
        self.variant = variant or "KHAZAD"
        # Round constants c^r = [SBOX[8*r + j] for j in 0..7]
        c = [[SBOX[(8 * r + j) & 0xFF] for j in range(8)] for r in range(rounds + 1)]
        # Key schedule: K^{-2} = key[:8], K^{-1} = key[8:16], K^r = theta(gamma(K^{r-1} ^ c^r)) ^ K^{r-2}
        km2 = list(key[:8])
        km1 = list(key[8:16])
        self.round_keys: List[List[int]] = []
        for r in range(rounds + 1):
            kr = _xor8(_theta(_gamma(_xor8(km1, c[r]))), km2)
            self.round_keys.append(kr)
            km2, km1 = km1, kr

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("KHAZAD block must be 8 bytes")
        s = _xor8(list(block), self.round_keys[0])
        for r in range(1, self.rounds):
            s = _xor8(_theta(_gamma(s)), self.round_keys[r])
        # Final round omits theta
        s = _xor8(_gamma(s), self.round_keys[self.rounds])
        return bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 8:
            raise ValueError("KHAZAD block must be 8 bytes")
        # Because both gamma and theta are exact involutions, decryption is identical with reversed/theta'd round keys!
        dec_keys = [self.round_keys[self.rounds]] + [
            _theta(self.round_keys[r]) for r in range(self.rounds - 1, 0, -1)
        ] + [self.round_keys[0]]
        s = _xor8(list(block), dec_keys[0])
        for r in range(1, self.rounds):
            s = _xor8(_theta(_gamma(s)), dec_keys[r])
        s = _xor8(_gamma(s), dec_keys[self.rounds])
        return bytes(s)

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 8]) for i in range(0, len(raw), 8)).hex()
