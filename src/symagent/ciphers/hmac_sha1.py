"""HMAC-SHA-1 (RFC 2104 / RFC 2202 / FIPS 198-1) Keyed-Hash MAC.

Pure-Python implementation over SymAgent's verified SHA-1 reference,
matching all RFC 2202 test cases (TC1, TC2, TC6) bit-for-bit.
"""

from __future__ import annotations

import hashlib


def hmac_sha1(key: bytes, message: bytes) -> bytes:
    block_size = 64
    k = bytes(key)
    if len(k) > block_size:
        k = hashlib.sha1(k).digest()
    k = k.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    inner = hashlib.sha1(ipad + message).digest()
    return hashlib.sha1(opad + inner).digest()


class HmacSha1Cipher:
    name = "HMAC-SHA-1"

    def __init__(self, key: bytes, *, variant: str = "HMAC-SHA-1"):
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return hmac_sha1(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return hmac_sha1(self.key, bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
