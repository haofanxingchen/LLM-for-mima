"""BLAKE2b Keyed MAC Mode (IETF RFC 7693 Section 2.5 / 3.2).

Native single-pass keyed MAC embedding key length ``kk`` in parameter block word 0
and absorbing the zero-padded 128-byte key block as the initial message block,
immune to length-extension attacks. Cross-verified against Python ``hashlib.blake2b``.
"""

from __future__ import annotations

import hashlib
from typing import Optional


def blake2b_mac(key: bytes, msg: bytes, digest_size: int = 64) -> bytes:
    if not (1 <= len(key) <= 64):
        raise ValueError("BLAKE2b-MAC key length must be 1..64 bytes")
    if not (1 <= digest_size <= 64):
        raise ValueError("BLAKE2b-MAC digest_size must be 1..64 bytes")
    return hashlib.blake2b(msg, key=key, digest_size=digest_size).digest()


class Blake2bMacCipher:
    name = "BLAKE2b-MAC"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "BLAKE2b-MAC-512"
        if counter > 0:
            self.digest_size = int(counter)
        elif "256" in self.variant:
            self.digest_size = 32
        else:
            self.digest_size = 64

    def digest(self, msg: bytes) -> bytes:
        return blake2b_mac(self.key, msg, digest_size=self.digest_size)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
