"""Reference implementation of Whirlpool (ISO/IEC 10118-3, Rijmen & Barreto 2003).

512-bit cryptographic hash function using the Miyaguchi-Preneel compression mode
over the 10-round 512-bit AES-like block cipher W.
"""
from __future__ import annotations

from typing import Optional

# Mini-boxes E, E^-1, R defining the ISO/IEC 10118-3 Whirlpool 8x8 S-box
_E = (0x1, 0xB, 0x9, 0xC, 0xD, 0x6, 0xF, 0x3, 0xE, 0x8, 0x7, 0x4, 0xA, 0x2, 0x5, 0x0)
_E_INV = tuple(_E.index(i) for i in range(16))
_R = (0x7, 0xC, 0xB, 0xD, 0xE, 0x4, 0x9, 0xF, 0x6, 0x3, 0x8, 0xA, 0x2, 0x5, 0x1, 0x0)


def _build_sbox() -> tuple[int, ...]:
    table = []
    for x in range(256):
        u, v = x >> 4, x & 0xF
        a = _E[u]
        b = _E_INV[v]
        r = _R[a ^ b]
        table.append((_E[a ^ r] << 4) | _E_INV[b ^ r])
    return tuple(table)


WHIRLPOOL_SBOX = _build_sbox()

# Circulant MDS matrix row cir(1, 1, 4, 1, 8, 5, 2, 9) over GF(2^8) mod x^8+x^4+x^3+x^2+1 (0x11D)
_C_ROW = (1, 1, 4, 1, 8, 5, 2, 9)
_C_MAT = [[_C_ROW[(j - i) % 8] for j in range(8)] for i in range(8)]


def _gf_mul_11d(a: int, b: int) -> int:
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


def _round_fn(state: list[list[int]], rkey: list[list[int]]) -> list[list[int]]:
    # gamma: SubBytes
    s = [[WHIRLPOOL_SBOX[state[r][c]] for c in range(8)] for r in range(8)]
    # pi: ShiftColumns (column j shifted downward by j)
    p = [[s[(r - c) % 8][c] for c in range(8)] for r in range(8)]
    # theta: MixRows (row * C over GF(2^8))
    t = [[0] * 8 for _ in range(8)]
    for r in range(8):
        row = p[r]
        for c in range(8):
            acc = 0
            for k in range(8):
                acc ^= _gf_mul_11d(row[k], _C_MAT[k][c])
            t[r][c] = acc ^ rkey[r][c]
    return t


def _round_constant(r: int) -> list[list[int]]:
    rc = [[0] * 8 for _ in range(8)]
    for j in range(8):
        rc[0][j] = WHIRLPOOL_SBOX[8 * (r - 1) + j]
    return rc


def _compress(h: bytes, block: bytes) -> bytes:
    k = [[h[r * 8 + c] for c in range(8)] for r in range(8)]
    m = [[block[r * 8 + c] for c in range(8)] for r in range(8)]
    state = [[m[r][c] ^ k[r][c] for c in range(8)] for r in range(8)]
    for rnd in range(1, 11):
        k = _round_fn(k, _round_constant(rnd))
        state = _round_fn(state, k)
    out = bytearray(64)
    for r in range(8):
        for c in range(8):
            out[r * 8 + c] = state[r][c] ^ h[r * 8 + c] ^ block[r * 8 + c]
    return bytes(out)


def whirlpool_digest(data: bytes) -> bytes:
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 32:
        padded.append(0)
    padded.extend(bit_len.to_bytes(32, "big"))
    h = bytes(64)
    for i in range(0, len(padded), 64):
        h = _compress(h, bytes(padded[i:i + 64]))
    return h


class WhirlpoolHash:
    """Whirlpool 512-bit cryptographic hash function (ISO/IEC 10118-3)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("Whirlpool does not take a key")
        self.variant = variant or "Whirlpool"

    def digest(self, data: bytes) -> bytes:
        return whirlpool_digest(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
