"""Reference implementation of JH (Hongjun Wu, SHA-3 finalist, 42 rounds).

Supports JH-224, JH-256, JH-384, and JH-512 using the 1024-bit generalized
AES-like bijective permutation E_8 with 42 rounds and dynamic S0/S1 selection.
"""
from __future__ import annotations

import math
from typing import Optional

_SBOX = (
    (9, 0, 4, 11, 13, 12, 3, 15, 1, 10, 2, 6, 7, 5, 8, 14),
    (3, 12, 6, 13, 5, 7, 1, 9, 15, 2, 0, 4, 11, 10, 14, 8),
)


def _linear_L(a: int, b: int) -> tuple[int, int]:
    b ^= ((a << 1) ^ (a >> 3) ^ ((a >> 2) & 2)) & 0xF
    a ^= ((b << 1) ^ (b >> 3) ^ ((b >> 2) & 2)) & 0xF
    return a, b


def _perm_P(arr: list[int]) -> list[int]:
    n = len(arr)
    half = n >> 1
    # pi_d: swap A[4i+2], A[4i+3]
    tmp = arr[:]
    for i in range(0, n, 4):
        tmp[i + 2], tmp[i + 3] = tmp[i + 3], tmp[i + 2]
    # P'_d: even -> first half, odd -> second half
    out = [0] * n
    for i in range(half):
        out[i] = tmp[2 * i]
        out[i + half] = tmp[2 * i + 1]
    # phi_d: swap adjacent pairs in second half
    for i in range(half, n, 2):
        out[i], out[i + 1] = out[i + 1], out[i]
    return out


def _round_constant_0() -> list[int]:
    """First 64 nibbles (256 bits) of fractional part of sqrt(2)."""
    frac = math.isqrt(2 << 512) - (1 << 256)
    return [(frac >> (252 - 4 * i)) & 0xF for i in range(64)]


def _generate_round_constants() -> list[list[int]]:
    """Precompute 42 round constants (each 256 bits as list of 256 bits)."""
    c = _round_constant_0()
    consts: list[list[int]] = []
    for _ in range(42):
        bits = []
        for nib in c:
            bits.extend([(nib >> 3) & 1, (nib >> 2) & 1, (nib >> 1) & 1, nib & 1])
        consts.append(bits)
        # Update c using R_6 with S0
        c = [_SBOX[0][x] for x in c]
        for i in range(0, 64, 2):
            c[i], c[i + 1] = _linear_L(c[i], c[i + 1])
        c = _perm_P(c)
    return consts


_ROUND_CONSTANTS = _generate_round_constants()


def _group_1024(state: bytes) -> list[int]:
    """Convert 128-byte state to 256 4-bit nibbles via JH initial grouping."""
    bits = []
    for byte in state:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    arr = [0] * 256
    for i in range(128):
        arr[2 * i] = (
            (bits[i] << 3)
            | (bits[i + 256] << 2)
            | (bits[i + 512] << 1)
            | bits[i + 768]
        )
        arr[2 * i + 1] = (
            (bits[i + 128] << 3)
            | (bits[i + 384] << 2)
            | (bits[i + 640] << 1)
            | bits[i + 896]
        )
    return arr


def _degroup_1024(arr: list[int]) -> bytes:
    """Inverse of _group_1024: 256 4-bit nibbles -> 128-byte state."""
    bits = [0] * 1024
    for i in range(128):
        a0, a1 = arr[2 * i], arr[2 * i + 1]
        bits[i] = (a0 >> 3) & 1
        bits[i + 256] = (a0 >> 2) & 1
        bits[i + 512] = (a0 >> 1) & 1
        bits[i + 768] = a0 & 1
        bits[i + 128] = (a1 >> 3) & 1
        bits[i + 384] = (a1 >> 2) & 1
        bits[i + 640] = (a1 >> 1) & 1
        bits[i + 896] = a1 & 1
    out = bytearray(128)
    for b in range(128):
        val = 0
        base = b * 8
        for k in range(8):
            val = (val << 1) | bits[base + k]
        out[b] = val
    return bytes(out)


def _E8(state: bytes) -> bytes:
    arr = _group_1024(state)
    for r in range(42):
        rc = _ROUND_CONSTANTS[r]
        for i in range(256):
            arr[i] = _SBOX[rc[i]][arr[i]]
        for i in range(0, 256, 2):
            arr[i], arr[i + 1] = _linear_L(arr[i], arr[i + 1])
        arr = _perm_P(arr)
    return _degroup_1024(arr)


def _F8(h: bytes, m: bytes) -> bytes:
    x = bytearray(h)
    for i in range(64):
        x[i] ^= m[i]
    y = bytearray(_E8(bytes(x)))
    for i in range(64):
        y[64 + i] ^= m[i]
    return bytes(y)


_IV_CACHE: dict[int, bytes] = {}


def _jh_iv(digest_bits: int) -> bytes:
    if digest_bits not in _IV_CACHE:
        h_init = digest_bits.to_bytes(2, "big") + bytes(126)
        _IV_CACHE[digest_bits] = _F8(h_init, bytes(64))
    return _IV_CACHE[digest_bits]


def jh_digest(data: bytes, digest_bits: int = 256) -> bytes:
    if digest_bits not in (224, 256, 384, 512):
        raise ValueError(f"unsupported JH digest size: {digest_bits}")
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    # JH always appends at least 384 + 128 = 512 bits when message is multiple of 512,
    # specifically pad with zeros until len % 64 == 48 (leaving 16 bytes for 128-bit length),
    # with at least 48 zero bytes if len(data) % 64 == 0: wait: JH spec says:
    # append '1', then 384 - 1 + ((-l) mod 512) zeros, then 128-bit big-endian bit length.
    zero_bytes = ((47 - (len(data) % 64)) % 64)
    if len(data) % 64 == 0:
        # 1 byte (0x80) + 47 zero bytes + 16 length bytes = 64 bytes total!
        # Wait: in JH spec, padding adds at least 512 bits ONLY? Let's follow exact JH formula:
        # Pad length = 512 - (l mod 512) + 512? No: JH spec Section 2.1:
        # "append 1, followed by 384 - 1 + ((-l) mod 512) zeros, followed by 128-bit length"
        # Notice: 1 + 383 + ((-l) mod 512) + 128 = 512 + ((-l) mod 512) bits!
        # When l=0: 512 bits = 64 bytes -> 0x80 + 47 zero bytes + 16-byte length!
        # When l=24 ("abc", 3 bytes): (-24) mod 512 = 488 bits -> 512 + 488 = 1000 bits -> total 1024 bits = 128 bytes!
        pass
    pad_zero_bits = 383 + ((-bit_len) % 512)
    # Since bit_len is a multiple of 8, 1 + pad_zero_bits = 384 + ((-bit_len) % 512) bits
    # We already appended 0x80 (8 bits = '1' + 7 zeros), so append (pad_zero_bits - 7) // 8 zero bytes
    padded.extend(bytes((pad_zero_bits - 7) // 8))
    padded.extend(bit_len.to_bytes(16, "big"))

    h = _jh_iv(digest_bits)
    for i in range(0, len(padded), 64):
        h = _F8(h, bytes(padded[i:i + 64]))
    return h[128 - (digest_bits // 8):]


class JhHash:
    """JH SHA-3 finalist cryptographic hash function (JH-256 / JH-512)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("JH does not take a key")
        self.variant = variant or "JH-256"
        if "512" in self.variant:
            self.digest_bits = 512
        elif "384" in self.variant:
            self.digest_bits = 384
        elif "224" in self.variant:
            self.digest_bits = 224
        else:
            self.digest_bits = 256

    def digest(self, data: bytes) -> bytes:
        return jh_digest(data, self.digest_bits)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
