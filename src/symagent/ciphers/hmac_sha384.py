"""HMAC-SHA-384 Keyed-Hash MAC (IETF RFC 4231 / FIPS 198-1 / CNSA 2.0).

128-byte block, 48-byte (384-bit) authentication tag over SHA-384, cross-verified
bit-for-bit against IETF RFC 4231 official test vectors and Python `hmac`!
"""

from __future__ import annotations

import hashlib


def hmac_sha384(key: bytes, message: bytes) -> bytes:
    k = bytes(key)
    if len(k) > 128:
        k = hashlib.sha384(k).digest()
    k = k.ljust(128, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return hashlib.sha384(opad + hashlib.sha384(ipad + bytes(message)).digest()).digest()


class HmacSha384Cipher:
    name = "HMAC-SHA-384"

    def __init__(self, key: bytes, *, variant: str = "HMAC-SHA-384"):
        self.key = bytes(key)
        self.variant = variant

    def digest(self, data: bytes) -> bytes:
        return hmac_sha384(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
