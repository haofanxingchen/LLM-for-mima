"""Reference implementation of SipHash-c-d (default SipHash-2-4).

Follows the official specification by Jean-Philippe Aumasson and Daniel J.
Bernstein (*SipHash: a fast short-input PRF*, Indocrypt 2012 / ePrint 2012/351).
"""

from __future__ import annotations

import struct
from typing import List, Optional

MASK64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64


def sipround(state: List[int]) -> None:
    """In-place ARX SipRound over four 64-bit words ``[v0, v1, v2, v3]``."""
    v0, v1, v2, v3 = state
    v0 = (v0 + v1) & MASK64
    v1 = _rotl64(v1, 13) ^ v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & MASK64
    v3 = _rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & MASK64
    v3 = _rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & MASK64
    v1 = _rotl64(v1, 17) ^ v2
    v2 = _rotl64(v2, 32)
    state[0], state[1], state[2], state[3] = v0, v1, v2, v3


def siphash(key: bytes, msg: bytes, *, c_rounds: int = 2, d_rounds: int = 4) -> bytes:
    """Compute SipHash-c-d returning the 8-byte little-endian tag (matches official ``test.c``)."""
    if len(key) != 16:
        raise ValueError("SipHash key must be 16 bytes")
    k0, k1 = struct.unpack("<2Q", key)
    state = [
        k0 ^ 0x736F6D6570736575,
        k1 ^ 0x646F72616E646F6D,
        k0 ^ 0x6C7967656E657261,
        k1 ^ 0x7465646279746573,
    ]
    n_full = (len(msg) // 8) * 8
    for off in range(0, n_full, 8):
        m = struct.unpack("<Q", msg[off:off + 8])[0]
        state[3] ^= m
        for _ in range(c_rounds):
            sipround(state)
        state[0] ^= m

    b = (len(msg) & 0xFF) << 56
    rem = msg[n_full:]
    for i, byte in enumerate(rem):
        b |= byte << (8 * i)
    state[3] ^= b
    for _ in range(c_rounds):
        sipround(state)
    state[0] ^= b

    state[2] ^= 0xFF
    for _ in range(d_rounds):
        sipround(state)
    tag = (state[0] ^ state[1] ^ state[2] ^ state[3]) & MASK64
    return struct.pack("<Q", tag)


class SipHashCipher:
    """Keyed PRF/MAC adapter with ``digest_hex`` for ``symagent verify``."""

    key_bytes = 16
    block_bytes = 8

    def __init__(self, key: bytes, nonce: bytes = b"",
                 variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SipHash key must be 16 bytes")
        self.key = key
        self.variant = variant or "SipHash-2-4"
        if "1-3" in self.variant:
            self.c_rounds, self.d_rounds = 1, 3
        elif "4-8" in self.variant:
            self.c_rounds, self.d_rounds = 4, 8
        else:
            self.c_rounds, self.d_rounds = 2, 4

    def digest(self, msg: bytes) -> bytes:
        return siphash(self.key, msg, c_rounds=self.c_rounds, d_rounds=self.d_rounds)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
