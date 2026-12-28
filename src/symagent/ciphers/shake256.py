"""NIST FIPS 202 SHAKE128 & SHAKE256 Extendable-Output Functions (XOF).

Pure-Python Keccak-f[1600] sponge with FIPS 202 4-bit suffix 1111 (domain
separator byte 0x1F) and pad10*1 rule via SymAgent's verified `cshake` engine.
Cross-verified bit-for-bit against Python `hashlib.shake_128` / `hashlib.shake_256`.
"""

from __future__ import annotations

from .cshake import cshake128, cshake256


def shake128(message: bytes, out_len: int = 32) -> bytes:
    return cshake128(message, out_len, func_name=b"", custom=b"")


def shake256(message: bytes, out_len: int = 32) -> bytes:
    return cshake256(message, out_len, func_name=b"", custom=b"")


class Shake256Cipher:
    name = "SHAKE256"

    def __init__(self, key: bytes = b"", *, variant: str = "SHAKE256-256", out_len: int = 32):
        self.key = bytes(key)
        self.variant = variant
        self.is_128 = "128" in (variant or "")
        self.out_len = int(out_len)

    def digest(self, data: bytes) -> bytes:
        return shake128(data, self.out_len) if self.is_128 else shake256(data, self.out_len)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
