"""NIST SP 800-185 §4.3.1 KMACXOF128 Extendable-Output Keccak MAC."""
from __future__ import annotations

from typing import Optional

from .kmac import kmac128


def kmac_xof128(key: bytes, data: bytes, out_len: int = 32, *, custom: bytes = b"") -> bytes:
    return kmac128(key, data, out_len=out_len, custom=custom, xof=True)


class KmacXof128Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.custom = bytes(nonce)
        self.variant = variant or "KMACXOF128"

    def digest(self, data: bytes, out_len: int = 32) -> bytes:
        return kmac_xof128(self.key, data, out_len=out_len, custom=self.custom)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex), out_len=32).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
