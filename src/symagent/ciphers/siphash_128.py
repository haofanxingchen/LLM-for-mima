"""SipHash-2-4-128 (128-Bit Output ARX PRF/MAC, Aumasson-Bernstein).

Extends SipHash-2-4 to a 128-bit (16-byte) tag via initial domain separation
``v1 ^= 0xEE`` and double finalization (``v2 ^= 0xEE`` -> 4 rounds -> h0,
then ``v1 ^= 0xDD`` -> 4 rounds -> h1), eliminating 64-bit birthday collisions.
Matches the official reference ``siphash.c`` vectors bit-for-bit.
"""

from __future__ import annotations

import struct
from typing import Optional

from .siphash import MASK64, sipround


def siphash128(key: bytes, msg: bytes, *, c_rounds: int = 2, d_rounds: int = 4) -> bytes:
    """Compute SipHash-c-d-128 returning a 16-byte little-endian tag."""
    if len(key) != 16:
        raise ValueError("SipHash-128 requires a 16-byte key")
    k0, k1 = struct.unpack("<2Q", key)
    state = [
        k0 ^ 0x736F6D6570736575,
        k1 ^ 0x646F72616E646F6D ^ 0xEE,
        k0 ^ 0x6C7967656E657261,
        k1 ^ 0x7465646279746573,
    ]
    n_full = (len(msg) // 8) * 8
    for off in range(0, n_full, 8):
        m = struct.unpack("<Q", msg[off : off + 8])[0]
        state[3] ^= m
        for _ in range(c_rounds):
            sipround(state)
        state[0] ^= m

    b = (len(msg) & 0xFF) << 56
    for i, byte in enumerate(msg[n_full:]):
        b |= byte << (8 * i)
    state[3] ^= b
    for _ in range(c_rounds):
        sipround(state)
    state[0] ^= b

    state[2] ^= 0xEE
    for _ in range(d_rounds):
        sipround(state)
    h0 = (state[0] ^ state[1] ^ state[2] ^ state[3]) & MASK64

    state[1] ^= 0xDD
    for _ in range(d_rounds):
        sipround(state)
    h1 = (state[0] ^ state[1] ^ state[2] ^ state[3]) & MASK64
    return struct.pack("<2Q", h0, h1)


class SipHash128Cipher:
    name = "SipHash-128"
    key_bytes = 16
    block_bytes = 8

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SipHash-128 requires a 16-byte key")
        self.key = bytes(key)
        self.variant = variant or "SipHash-2-4-128"
        self.c_rounds, self.d_rounds = (1, 3) if "1-3" in self.variant else (2, 4)

    def digest(self, msg: bytes) -> bytes:
        return siphash128(self.key, msg, c_rounds=self.c_rounds, d_rounds=self.d_rounds)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
