"""Reference implementation of Grøstl (Grøstl-256 and Grøstl-512, SHA-3 finalist).

Reference: Praveen Gauravaram, Lars R. Knudsen, Krystian Matusiewicz,
Florian Mendel, Christian Rechberger, Martin Schläffer, Søren S. Thomsen,
"Grøstl - a SHA-3 candidate", Version 2.0.1 (SHA-3 Round 3).
"""
from __future__ import annotations

from typing import Optional

from .snow_v import _AES_SBOX as AES_SBOX


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


_MIX_FIRST_ROW = (2, 2, 3, 4, 5, 3, 5, 7)
_MIX_MATRIX = [
    [_MIX_FIRST_ROW[(j - i) % 8] for j in range(8)]
    for i in range(8)
]

_SHIFT_P_512 = (0, 1, 2, 3, 4, 5, 6, 7)
_SHIFT_Q_512 = (1, 3, 5, 7, 0, 2, 4, 6)
_SHIFT_P_1024 = (0, 1, 2, 3, 4, 5, 6, 11)
_SHIFT_Q_1024 = (1, 3, 5, 11, 0, 2, 4, 6)


def _bytes_to_matrix(data: bytes, cols: int) -> list[list[int]]:
    return [[data[c * 8 + r] for c in range(cols)] for r in range(8)]


def _matrix_to_bytes(mat: list[list[int]], cols: int) -> bytes:
    out = bytearray(cols * 8)
    for c in range(cols):
        for r in range(8):
            out[c * 8 + r] = mat[r][c]
    return bytes(out)


def _perm(data: bytes, is_q: bool, cols: int, rounds: int) -> bytes:
    mat = _bytes_to_matrix(data, cols)
    if cols == 8:
        shifts = _SHIFT_Q_512 if is_q else _SHIFT_P_512
    else:
        shifts = _SHIFT_Q_1024 if is_q else _SHIFT_P_1024

    for rnd in range(rounds):
        # AddRoundConstant
        if is_q:
            for r in range(7):
                for c in range(cols):
                    mat[r][c] ^= 0xFF
            for c in range(cols):
                mat[7][c] ^= 0xFF ^ (c << 4) ^ rnd
        else:
            for c in range(cols):
                mat[0][c] ^= (c << 4) ^ rnd

        # SubBytes
        for r in range(8):
            row = mat[r]
            for c in range(cols):
                row[c] = AES_SBOX[row[c]]

        # ShiftBytes
        for r in range(8):
            sh = shifts[r]
            mat[r] = mat[r][sh:] + mat[r][:sh]

        # MixBytes
        new_mat = [[0] * cols for _ in range(8)]
        for c in range(cols):
            col = [mat[r][c] for r in range(8)]
            for r in range(8):
                acc = 0
                mrow = _MIX_MATRIX[r]
                for k in range(8):
                    acc ^= _gf_mul(mrow[k], col[k])
                new_mat[r][c] = acc
        mat = new_mat

    return _matrix_to_bytes(mat, cols)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def groestl_digest(data: bytes, digest_bits: int = 256) -> bytes:
    if digest_bits not in (224, 256, 384, 512):
        raise ValueError(f"unsupported Grøstl digest size: {digest_bits}")
    is_wide = digest_bits > 256
    cols = 16 if is_wide else 8
    rounds = 14 if is_wide else 10
    block_bytes = cols * 8

    # Padding: 1-bit (0x80), zeros, 64-bit big-endian block count
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) + 8) % block_bytes != 0:
        padded.append(0)
    num_blocks = (len(padded) + 8) // block_bytes
    padded.extend(num_blocks.to_bytes(8, "big"))

    # IV: big-endian encoding of digest_bits in the last 8 bytes of state
    h = bytes(block_bytes - 8) + digest_bits.to_bytes(8, "big")
    for i in range(0, len(padded), block_bytes):
        m = bytes(padded[i:i + block_bytes])
        hm = _xor_bytes(h, m)
        h = _xor_bytes(_xor_bytes(_perm(hm, False, cols, rounds), _perm(m, True, cols, rounds)), h)

    # Output transformation: trunc_n(P(h) ^ h)
    out = _xor_bytes(_perm(h, False, cols, rounds), h)
    return out[block_bytes - (digest_bits // 8):]


class GroestlHash:
    """Grøstl SHA-3 finalist hash function (Grøstl-256 / Grøstl-512)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("Grøstl does not take a key")
        self.variant = variant or "Groestl-256"
        if "512" in self.variant:
            self.digest_bits = 512
            self.block_bytes = 128
        elif "384" in self.variant:
            self.digest_bits = 384
            self.block_bytes = 128
        elif "224" in self.variant:
            self.digest_bits = 224
            self.block_bytes = 64
        else:
            self.digest_bits = 256
            self.block_bytes = 64

    def digest(self, data: bytes) -> bytes:
        return groestl_digest(data, self.digest_bits)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
