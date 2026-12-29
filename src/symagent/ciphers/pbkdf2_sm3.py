"""GM/T 0004-2012 + RFC 8018 PBKDF2-HMAC-SM3 (Chinese National Standard Password KDF)."""
from __future__ import annotations

import struct
from typing import Optional

from .hmac_sm3 import hmac_sm3


def pbkdf2_sm3(password: bytes, salt: bytes, iterations: int = 1000, dklen: int = 32) -> bytes:
    out = bytearray()
    block_idx = 1
    while len(out) < dklen:
        u = hmac_sm3(password, salt + struct.pack(">I", block_idx))
        t = bytearray(u)
        for _ in range(1, iterations):
            u = hmac_sm3(password, u)
            for i in range(32):
                t[i] ^= u[i]
        out.extend(t)
        block_idx += 1
    return bytes(out[:dklen])


class Pbkdf2Sm3Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._password = key
        self._salt = nonce
        self._iterations = counter if counter > 0 else 256
        self._variant = variant or "PBKDF2-HMAC-SM3"

    def digest(self, data: bytes) -> bytes:
        salt = self._salt if self._salt else data
        return pbkdf2_sm3(self._password, salt, iterations=self._iterations, dklen=32)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
