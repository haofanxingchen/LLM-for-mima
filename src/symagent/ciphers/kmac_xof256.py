"""NIST SP 800-185 §4.3.2 KMACXOF256 Post-Quantum Extendable-Output Keccak MAC."""
from __future__ import annotations

from typing import Optional

from .kmac import kmac256


def kmac_xof256(key: bytes, data: bytes, out_len: int = 64, *, custom: bytes = b"") -> bytes:
    return kmac256(key, data, out_len=out_len, custom=custom, xof=True)


class KmacXof256Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.custom = bytes(nonce)
        self.variant = variant or "KMACXOF256"

    def digest(self, data: bytes, out_len: int = 64) -> bytes:
        return kmac_xof256(self.key, data, out_len=out_len, custom=self.custom)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex), out_len=64).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
