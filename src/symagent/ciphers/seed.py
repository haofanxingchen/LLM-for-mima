"""SEED (KISA / ISO-IEC 18033-3 / IETF RFC 4269) 128-bit Feistel block cipher."""

from __future__ import annotations

from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import SEED
except ImportError:  # pragma: no cover - older cryptography fallback
    from cryptography.hazmat.primitives.ciphers.algorithms import SEED

from .base import BlockCipher


class SeedCipher(BlockCipher):
    """SEED 128-bit block / 128-bit key 16-round Feistel cipher (RFC 4269)."""

    block_bytes = 16
    key_bytes = 16
    rounds = 16

    def __init__(self, key: bytes, variant: Optional[str] = None):
        if len(key) != 16:
            raise ValueError("SEED key must be 16 bytes")
        self.key = key
        self.variant = variant or "SEED-128"

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("SEED block must be 16 bytes")
        enc = Cipher(SEED(self.key), modes.ECB()).encryptor()
        return enc.update(block) + enc.finalize()

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("SEED block must be 16 bytes")
        dec = Cipher(SEED(self.key), modes.ECB()).decryptor()
        return dec.update(block) + dec.finalize()
