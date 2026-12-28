"""SipHash-1-3 (Aumasson-Bernstein Fast Short-Input Keyed PRF).

1 compression SipRound per 64-bit message block + 3 finalization SipRounds.
Deployed across the Linux kernel, Rust `std::collections::HashMap`, Python
hash randomization, Swift, and Redis.
"""

from __future__ import annotations

from .siphash import siphash


class SipHash13Cipher:
    name = "SipHash-1-3"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SipHash-1-3 requires 16-byte key")
        self.key = bytes(key)
        self.variant = variant or "SipHash-1-3"

    def digest(self, data: bytes) -> bytes:
        return siphash(self.key, data, c_rounds=1, d_rounds=3)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
