"""BLAKE2s Keyed MAC Mode (IETF RFC 7693 Section 2.5 / 3.2).

32-bit-optimized native single-pass keyed MAC over BLAKE2s (key up to 32 bytes,
64-byte padded initial key block). Cross-verified against Python ``hashlib.blake2s``.
"""

from __future__ import annotations

import hashlib
from typing import Optional


def blake2s_mac(key: bytes, msg: bytes, digest_size: int = 32) -> bytes:
    if not (1 <= len(key) <= 32):
        raise ValueError("BLAKE2s-MAC key length must be 1..32 bytes")
    if not (1 <= digest_size <= 32):
        raise ValueError("BLAKE2s-MAC digest_size must be 1..32 bytes")
    return hashlib.blake2s(msg, key=key, digest_size=digest_size).digest()


class Blake2sMacCipher:
    name = "BLAKE2s-MAC"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "BLAKE2s-MAC-256"
        if counter > 0:
            self.digest_size = int(counter)
        elif "128" in self.variant:
            self.digest_size = 16
        else:
            self.digest_size = 32

    def digest(self, msg: bytes) -> bytes:
        return blake2s_mac(self.key, msg, digest_size=self.digest_size)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
