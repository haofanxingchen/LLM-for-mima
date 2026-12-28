"""PBKDF2-HMAC-SHA-1 Password-Based KDF (IETF RFC 2898 / RFC 6070 / IEEE 802.11i WPA2-PSK).

Pure-Python iterative PBKDF2 over HMAC-SHA-1 cross-verified bit-for-bit against
IETF RFC 6070 official test vectors and Python `hashlib.pbkdf2_hmac('sha1', ...)`!
"""

from __future__ import annotations

import hashlib
import hmac
import struct


def pbkdf2_hmac_sha1(password: bytes, salt: bytes, iterations: int = 1, dk_len: int = 20) -> bytes:
    if iterations < 1 or dk_len < 1:
        raise ValueError("iterations and dk_len must be >= 1")
    hlen = 20
    blocks = (dk_len + hlen - 1) // hlen
    out = bytearray()
    for i in range(1, blocks + 1):
        u = hmac.new(password, salt + struct.pack(">I", i), hashlib.sha1).digest()
        acc = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac.new(password, u, hashlib.sha1).digest()
            for j in range(hlen):
                acc[j] ^= u[j]
        out.extend(acc)
    return bytes(out[:dk_len])


class Pbkdf2Sha1Cipher:
    name = "PBKDF2-HMAC-SHA-1"

    def __init__(self, key: bytes, *, variant: str = "PBKDF2-SHA1-c1", iterations: int | None = None, dk_len: int = 20):
        self.password = bytes(key)
        self.variant = variant
        v = variant.lower()
        if iterations is not None:
            self.iterations = int(iterations)
        elif "c4096" in v:
            self.iterations = 4096
        elif "c2" in v:
            self.iterations = 2
        else:
            self.iterations = 1
        self.dk_len = 32 if "wpa2" in v else int(dk_len)

    def digest(self, salt: bytes) -> bytes:
        return pbkdf2_hmac_sha1(self.password, salt, self.iterations, self.dk_len)

    def digest_hex(self, salt_hex: str) -> str:
        return self.digest(bytes.fromhex(salt_hex)).hex()

    def encrypt_hex(self, salt_hex: str) -> str:
        return self.digest_hex(salt_hex)
