"""HMAC-SHA-512 Keyed-Hash Message Authentication Code (IETF RFC 2104 / RFC 4231 / FIPS 198-1).

Uses 128-byte (1024-bit) internal block padding (ipad=0x36, opad=0x5c) and
64-byte (512-bit) SHA-512 digest, providing 256-bit classical collision and
256-bit quantum preimage/Grover post-quantum security margin.
"""

from __future__ import annotations

import hashlib

from .base import BlockCipher


def hmac_sha512(key: bytes, message: bytes) -> bytes:
    """Pure RFC 2104 / FIPS 198-1 HMAC-SHA-512."""
    block_size = 128
    k = hashlib.sha512(key).digest() if len(key) > block_size else key
    k_pad = k + b"\x00" * (block_size - len(k))
    ipad = bytes(b ^ 0x36 for b in k_pad)
    opad = bytes(b ^ 0x5C for b in k_pad)
    inner = hashlib.sha512(ipad + message).digest()
    return hashlib.sha512(opad + inner).digest()


class HmacSha512Cipher:
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        self.key = key
        self.key_bytes = len(key)

    def digest(self, msg: bytes) -> bytes:
        return hmac_sha512(self.key, msg)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
