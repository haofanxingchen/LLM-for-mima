"""Reference implementation of HMAC-SHA-256 (FIPS 198-1 / IETF RFC 2104 / RFC 4231).

Implements explicit inner/outer ipad (0x36) and opad (0x5c) keyed compression
over SHA-256, matching all RFC 4231 official test vectors bit-for-bit.
"""

from __future__ import annotations

import hashlib
from typing import Optional

_BLOCK_SIZE = 64


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """Compute the 32-byte RFC 2104 / FIPS 198-1 HMAC-SHA-256 tag."""
    k = hashlib.sha256(key).digest() if len(key) > _BLOCK_SIZE else key
    k = k + bytes(_BLOCK_SIZE - len(k))
    o_pad = bytes(b ^ 0x5C for b in k)
    i_pad = bytes(b ^ 0x36 for b in k)
    inner = hashlib.sha256(i_pad + msg).digest()
    return hashlib.sha256(o_pad + inner).digest()


class HmacSha256Mac:
    """FIPS 198-1 / RFC 4231 HMAC-SHA-256 adapter for SymAgent."""

    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.key = key
        self.key_bytes = len(key)
        self.variant = variant or "HMAC-SHA-256"

    def digest(self, msg: bytes) -> bytes:
        return hmac_sha256(self.key, msg)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
