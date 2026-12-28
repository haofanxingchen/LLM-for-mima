"""PBKDF2-HMAC-SHA-512 (RFC 8018 / NIST SP 800-132 / BIP-39 KDF).

Pure-Python 64-bit native PBKDF2 over HMAC-SHA-512, cross-verified bit-for-bit
against Python `hashlib.pbkdf2_hmac('sha512', ...)`.
"""

from __future__ import annotations

import struct

from .hmac_sha512 import hmac_sha512


def pbkdf2_hmac_sha512(password: bytes, salt: bytes, iterations: int = 1, dk_len: int = 64) -> bytes:
    if iterations < 1 or dk_len < 1:
        raise ValueError("iterations and dk_len must be >= 1")
    hlen = 64
    blocks = (dk_len + hlen - 1) // hlen
    out = bytearray()
    for i in range(1, blocks + 1):
        u = hmac_sha512(password, salt + struct.pack(">I", i))
        acc = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac_sha512(password, u)
            for j in range(hlen):
                acc[j] ^= u[j]
        out.extend(acc)
    return bytes(out[:dk_len])


class Pbkdf2Sha512Cipher:
    name = "PBKDF2-HMAC-SHA-512"

    def __init__(self, key: bytes, *, variant: str = "PBKDF2-SHA512-c1", iterations: int | None = None, dk_len: int = 64):
        self.password = bytes(key)
        self.variant = variant
        if iterations is not None:
            self.iterations = int(iterations)
        elif "c2" in variant.lower():
            self.iterations = 2
        else:
            self.iterations = 1
        self.dk_len = int(dk_len)

    def digest(self, salt: bytes) -> bytes:
        return pbkdf2_hmac_sha512(self.password, salt, self.iterations, self.dk_len)

    def digest_hex(self, salt_hex: str) -> str:
        return self.digest(bytes.fromhex(salt_hex)).hex()

    def encrypt_hex(self, salt_hex: str) -> str:
        return self.digest_hex(salt_hex)
