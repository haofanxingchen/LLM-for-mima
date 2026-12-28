"""SipHash-4-8 (Aumasson-Bernstein INDOCRYPT 2012 High-Security Conservative PRF).

4 compression SipRounds per 64-bit message block + 8 finalization SipRounds,
providing double the round margin of SipHash-2-4 for conservative MAC applications.
"""

from __future__ import annotations

from .siphash import siphash


class SipHash48Cipher:
    name = "SipHash-4-8"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SipHash-4-8 requires 16-byte key")
        self.key = bytes(key)
        self.variant = variant or "SipHash-4-8"

    def digest(self, data: bytes) -> bytes:
        return siphash(self.key, data, c_rounds=4, d_rounds=8)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
