"""Chaskey-8 Original 8-Round ARX Lightweight MAC (Mouha et al., SAC 2014).

Original 8-round permutation-based Even-Mansour MAC before the ISO/IEC 29192-6:2019
upgrade to 12-round Chaskey-LTS (prompted by Leurent's EUROCRYPT 2016 7/8-round
partitioned differential-linear attack with 2^48 data / 2^67 time).
"""

from __future__ import annotations

from typing import Optional

from .chaskey import chaskey_mac


class Chaskey8Mac:
    name = "Chaskey-8"
    key_bytes = 16
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Chaskey-8 requires a 16-byte key")
        self.key = bytes(key)
        self.variant = variant or "Chaskey-8"
        self.tag_bytes = 16 if "128" in self.variant else 8

    def digest(self, msg: bytes) -> bytes:
        return chaskey_mac(self.key, msg, rounds=8, tag_bytes=self.tag_bytes)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
