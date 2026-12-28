"""HMAC-SHA3-256 & HMAC-SHA3-512 (NIST FIPS 202 + FIPS 198-1).

Pure-Python HMAC over SHA3-256 (rate = 136 bytes) and SHA3-512 (rate = 72 bytes).
Cross-verified bit-for-bit against Python `hmac.new(..., hashlib.sha3_256/512)`.
"""

from __future__ import annotations

import hashlib


def hmac_sha3_256(key: bytes, msg: bytes) -> bytes:
    block_size = 136  # SHA3-256 sponge rate in bytes
    k = bytes(key)
    if len(k) > block_size:
        k = hashlib.sha3_256(k).digest()
    k = k.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return hashlib.sha3_256(opad + hashlib.sha3_256(ipad + msg).digest()).digest()


def hmac_sha3_512(key: bytes, msg: bytes) -> bytes:
    block_size = 72  # SHA3-512 sponge rate in bytes
    k = bytes(key)
    if len(k) > block_size:
        k = hashlib.sha3_512(k).digest()
    k = k.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return hashlib.sha3_512(opad + hashlib.sha3_512(ipad + msg).digest()).digest()


class HmacSha3Cipher:
    name = "HMAC-SHA3"

    def __init__(self, key: bytes, *, variant: str = "HMAC-SHA3-256"):
        self.key = bytes(key)
        self.variant = variant or "HMAC-SHA3-256"
        self.is_512 = "512" in self.variant

    def digest(self, data: bytes) -> bytes:
        return hmac_sha3_512(self.key, data) if self.is_512 else hmac_sha3_256(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
