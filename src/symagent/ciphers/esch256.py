"""Reference implementation of Esch256 (NIST LWC Finalist Sparkle384 Hash, Beierle et al., ToSC 2020).

256-bit lightweight ARX sponge hash instantiated over the 384-bit Sparkle384 permutation
(7 slim steps / 11 big steps) with 128-bit rate and Feistel message injection M_3.
"""
from __future__ import annotations

from typing import Optional

from .sparkle import esch256_digest


class Esch256Hash:
    """Esch256 256-bit sponge hash (Sparkle384_7 / Sparkle384_11)."""

    digest_bytes = 32

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Esch256"

    def digest(self, data: bytes) -> bytes:
        return esch256_digest(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()


__all__ = ["Esch256Hash", "esch256_digest"]
