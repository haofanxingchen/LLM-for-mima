"""NIST SP 800-185 cSHAKE128 & cSHAKE256 Customizable Extendable-Output Functions.

Pure-Python implementation of full 24-round Keccak-f[1600] + NIST SP 800-185
left_encode, right_encode, encode_string, and bytepad domain separation.
"""

from __future__ import annotations

import struct
from typing import List

from .base import BlockCipher

MASK64 = (1 << 64) - 1

KECCAK_RC_24 = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

ROT_OFFSETS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64 if n else (x & MASK64)


def keccak_f1600(state: List[int]) -> List[int]:
    """Full 24-round Keccak-f[1600] permutation."""
    a = [x & MASK64 for x in state]
    for rc in KECCAK_RC_24:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(a[x + 5 * y], ROT_OFFSETS[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y])
        a[0] ^= rc
    return a


def left_encode(x: int) -> bytes:
    """NIST SP 800-185 Section 2.3.1 left_encode(x)."""
    if x == 0:
        return b"\x01\x00"
    n = (x.bit_length() + 7) // 8
    return bytes([n]) + x.to_bytes(n, "big")


def right_encode(x: int) -> bytes:
    """NIST SP 800-185 Section 2.3.1 right_encode(x)."""
    if x == 0:
        return b"\x00\x01"
    n = (x.bit_length() + 7) // 8
    return x.to_bytes(n, "big") + bytes([n])


def encode_string(s: bytes) -> bytes:
    """NIST SP 800-185 Section 2.3.2 encode_string(S)."""
    return left_encode(len(s) * 8) + s


def bytepad(x: bytes, w: int) -> bytes:
    """NIST SP 800-185 Section 2.3.3 bytepad(X, w)."""
    z = bytearray(left_encode(w))
    z.extend(x)
    while len(z) % w != 0:
        z.append(0)
    return bytes(z)


def _keccak_sponge(data: bytes, rate_bytes: int, domain_sep: int, out_len: int) -> bytes:
    buf = bytearray(data)
    buf.append(domain_sep)
    while len(buf) % rate_bytes != 0:
        buf.append(0)
    buf[-1] ^= 0x80

    state = [0] * 25
    lanes = rate_bytes // 8
    for off in range(0, len(buf), rate_bytes):
        block = struct.unpack_from(f"<{lanes}Q", buf, off)
        for i in range(lanes):
            state[i] ^= block[i]
        state = keccak_f1600(state)

    out = bytearray()
    while len(out) < out_len:
        out.extend(struct.pack(f"<{lanes}Q", *state[:lanes]))
        if len(out) < out_len:
            state = keccak_f1600(state)
    return bytes(out[:out_len])


def cshake128(data: bytes, out_len: int = 32, *, func_name: bytes = b"", custom: bytes = b"") -> bytes:
    """NIST SP 800-185 cSHAKE128 (rate = 168 bytes, capacity = 256 bits)."""
    if not func_name and not custom:
        return _keccak_sponge(data, 168, 0x1F, out_len)
    prefix = bytepad(encode_string(func_name) + encode_string(custom), 168)
    return _keccak_sponge(prefix + data, 168, 0x04, out_len)


def cshake256(data: bytes, out_len: int = 64, *, func_name: bytes = b"", custom: bytes = b"") -> bytes:
    """NIST SP 800-185 cSHAKE256 (rate = 136 bytes, capacity = 512 bits)."""
    if not func_name and not custom:
        return _keccak_sponge(data, 136, 0x1F, out_len)
    prefix = bytepad(encode_string(func_name) + encode_string(custom), 136)
    return _keccak_sponge(prefix + data, 136, 0x04, out_len)


class CshakeCipher:
    """SymAgent adapter: key = customization string S; plaintext = message."""

    block_bytes = 32

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.custom = key
        self.func_name = nonce
        self.key_bytes = len(key)
        self.variant = variant or "cSHAKE128"

    def digest(self, msg: bytes) -> bytes:
        if "256" in self.variant:
            return cshake256(msg, 64, func_name=self.func_name, custom=self.custom)
        return cshake128(msg, 32, func_name=self.func_name, custom=self.custom)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
