"""Daemen & Rijmen (1998/2002) Rijndael-256/256 (256-Bit Block, 256-Bit Key, 14 Rounds).

Implements the authentic 256-bit block Rijndael specification (Nb=8 columns, Nk=8 words, Nr=14 rounds)
with ShiftRows offsets C=(0, 1, 3, 4), AES S-box, GF(2^8) MDS MixColumns, and full invertible decryption.
"""
from __future__ import annotations

from typing import Optional

from .snow_v import _AES_SBOX as _SBOX

_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A]
_SHIFTS = (0, 1, 3, 4)


def _xtime(a: int) -> int:
    return (((a << 1) & 0xFF) ^ 0x1B) if (a & 0x80) else ((a << 1) & 0xFF)


def _gmul(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _expand_key_256_256(key: bytes) -> list[list[int]]:
    """Expand 32-byte key into 15 round keys of 32 bytes each (Nb=8, Nk=8, Nr=14 -> 120 words)."""
    if len(key) != 32:
        raise ValueError("Rijndael-256/256 requires a 32-byte key")
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    total_words = 8 * (14 + 1)  # 120 words
    for i in range(8, total_words):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[temp[1]], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            temp[0] ^= _RCON[i // 8]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    rks: list[list[int]] = []
    for r in range(15):
        rk: list[int] = []
        for c in range(8):
            rk.extend(w[r * 8 + c])
        rks.append(rk)
    return rks


def _shift_rows(st: list[int], inv: bool = False) -> list[int]:
    out = [0] * 32
    for row in range(4):
        sh = _SHIFTS[row]
        for col in range(8):
            src_col = (col - sh) % 8 if inv else (col + sh) % 8
            out[col * 4 + row] = st[src_col * 4 + row]
    return out


def _mix_columns(st: list[int], inv: bool = False) -> list[int]:
    out = [0] * 32
    for col in range(8):
        a0, a1, a2, a3 = st[col * 4 : col * 4 + 4]
        if not inv:
            out[col * 4 + 0] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
            out[col * 4 + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
            out[col * 4 + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
            out[col * 4 + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
        else:
            out[col * 4 + 0] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
            out[col * 4 + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
            out[col * 4 + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
            out[col * 4 + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return out


class Rijndael256Cipher:
    block_bytes = 32
    key_bytes = 32

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._rks = _expand_key_256_256(key)
        self._variant = variant or "Rijndael-256/256"

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("Rijndael-256 block must be 32 bytes")
        st = [block[i] ^ self._rks[0][i] for i in range(32)]
        for r in range(1, 14):
            st = [_SBOX[b] for b in st]
            st = _shift_rows(st, inv=False)
            st = _mix_columns(st, inv=False)
            st = [st[i] ^ self._rks[r][i] for i in range(32)]
        st = [_SBOX[b] for b in st]
        st = _shift_rows(st, inv=False)
        st = [st[i] ^ self._rks[14][i] for i in range(32)]
        return bytes(st)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("Rijndael-256 block must be 32 bytes")
        st = [block[i] ^ self._rks[14][i] for i in range(32)]
        for r in range(13, 0, -1):
            st = _shift_rows(st, inv=True)
            st = [_INV_SBOX[b] for b in st]
            st = [st[i] ^ self._rks[r][i] for i in range(32)]
            st = _mix_columns(st, inv=True)
        st = _shift_rows(st, inv=True)
        st = [_INV_SBOX[b] for b in st]
        st = [st[i] ^ self._rks[0][i] for i in range(32)]
        return bytes(st)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        raw = bytes.fromhex(plaintext_hex)
        return b"".join(self.encrypt_block(raw[i : i + 32]) for i in range(0, len(raw), 32)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        raw = bytes.fromhex(ciphertext_hex)
        return b"".join(self.decrypt_block(raw[i : i + 32]) for i in range(0, len(raw), 32)).hex()
