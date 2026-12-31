"""Reference implementation of Esch384 (NIST LWC Finalist Sparkle512 Hash, Beierle et al., ToSC 2020).

384-bit lightweight ARX sponge hash instantiated over the 512-bit Sparkle512 permutation
(8 slim steps / 12 big steps) with 128-bit rate and Feistel message injection M_4.
"""
from __future__ import annotations

from typing import Optional

from .sparkle import esch384_digest


class Esch384Hash:
    """Esch384 384-bit sponge hash (Sparkle512_8 / Sparkle512_12)."""

    digest_bytes = 48

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Esch384"

    def digest(self, data: bytes) -> bytes:
        return esch384_digest(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()


__all__ = ["Esch384Hash", "esch384_digest"]
