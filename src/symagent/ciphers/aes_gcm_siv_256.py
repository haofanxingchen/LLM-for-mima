"""Reference implementation of AES-256-GCM-SIV (IETF RFC 8452 §4 / Appendix C.2).

Post-quantum L5 (256-bit key) Nonce Misuse-Resistant AEAD combining AES-256
and GF(2^128) POLYVAL with per-nonce 6-block key derivation.
"""
from __future__ import annotations

from typing import Optional

from .aes_gcm_siv import AesGcmSivCipher


class Aes256GcmSivCipher(AesGcmSivCipher):
    """RFC 8452 AES-256-GCM-SIV (32B key, 12B nonce, 16B tag)."""

    key_sizes = (32,)
    nonce_sizes = (12,)
    block_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("AES-256-GCM-SIV requires a 32-byte (256-bit) key")
        super().__init__(key, nonce=nonce, variant=variant or "AES-256-GCM-SIV", counter=counter)


__all__ = ["Aes256GcmSivCipher"]
