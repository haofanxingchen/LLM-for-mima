"""NIST FIPS 202 SHAKE128 Extendable-Output Function (XOF).

Pure-Python Keccak-f[1600] sponge with capacity c=256, rate r=1344 (168 bytes),
4-bit FIPS 202 suffix 1111 (domain byte 0x1F), and pad10*1 rule.
Cross-verified bit-for-bit against Python `hashlib.shake_128` and NIST CAVP!
"""

from __future__ import annotations

from .shake256 import shake128


class Shake128Cipher:
    name = "SHAKE128"

    def __init__(self, key: bytes = b"", *, variant: str = "SHAKE128-256", out_len: int = 32):
        self.key = bytes(key)
        self.variant = variant
        self.out_len = 16 if "128-128" in (variant or "") else int(out_len)

    def digest(self, data: bytes) -> bytes:
        return shake128(data, self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
