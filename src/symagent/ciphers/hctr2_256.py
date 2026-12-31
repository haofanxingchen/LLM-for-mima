"""Reference implementation of HCTR2-AES-256 (NIST Accordion Mode Post-Quantum Wide-Block Cipher).

Length-preserving tweakable enciphering mode combining AES-256 (14 rounds),
GF(2^128) POLYVAL universal hashing, and XCTR counter encryption.
"""
from __future__ import annotations

from typing import Optional

from .hctr2 import Hctr2Cipher


class Hctr2Aes256Cipher(Hctr2Cipher):
    """HCTR2-AES-256 (32-byte key, arbitrary tweak, length-preserving SPRP mode)."""

    key_sizes = (32,)
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("HCTR2-AES-256 requires a 32-byte (256-bit) key")
        super().__init__(key, nonce=nonce, variant=variant or "HCTR2-AES-256", counter=counter)


__all__ = ["Hctr2Aes256Cipher"]
