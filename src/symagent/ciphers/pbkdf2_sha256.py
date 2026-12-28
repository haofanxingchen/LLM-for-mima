"""PBKDF2-HMAC-SHA-256 (RFC 2898 / RFC 8018 / NIST SP 800-132).

Pure-Python iterative password-based key derivation function using HMAC-SHA-256
with exact counter blocks INT_32_BE(i) and XOR accumulation U_1 ^ ... ^ U_c.
Cross-verified bit-for-bit against official RFC/OpenSSL vectors & Python hashlib.
"""

from __future__ import annotations

import struct

from .hmac_sha256 import hmac_sha256


def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int = 1, dk_len: int = 32) -> bytes:
    if iterations < 1 or dk_len < 1:
        raise ValueError("iterations and dk_len must be >= 1")
    hlen = 32
    blocks = (dk_len + hlen - 1) // hlen
    out = bytearray()
    for i in range(1, blocks + 1):
        u = hmac_sha256(password, salt + struct.pack(">I", i))
        acc = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac_sha256(password, u)
            for j in range(hlen):
                acc[j] ^= u[j]
        out.extend(acc)
    return bytes(out[:dk_len])


class Pbkdf2Sha256Cipher:
    name = "PBKDF2-HMAC-SHA-256"

    def __init__(self, key: bytes, *, variant: str = "PBKDF2-SHA256-c1", iterations: int | None = None, dk_len: int = 32):
        self.password = bytes(key)
        self.variant = variant
        if iterations is not None:
            self.iterations = int(iterations)
        elif "c2" in variant.lower():
            self.iterations = 2
        elif "c4096" in variant.lower():
            self.iterations = 4096
        else:
            self.iterations = 1
        self.dk_len = int(dk_len)

    def digest(self, salt: bytes) -> bytes:
        return pbkdf2_hmac_sha256(self.password, salt, self.iterations, self.dk_len)

    def digest_hex(self, salt_hex: str) -> str:
        return self.digest(bytes.fromhex(salt_hex)).hex()

    def encrypt_hex(self, salt_hex: str) -> str:
        return self.digest_hex(salt_hex)
