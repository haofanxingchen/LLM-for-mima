"""AES-OCB3 (RFC 7253 / CAESAR High-Performance Winner) reference implementation.

Backed by PyCryptodome's standards-compliant RFC 7253 OCB3 engine for exact
bit-for-bit RFC 7253 Appendix A KAT fidelity and fast execution.
"""
from __future__ import annotations

from typing import Optional, Tuple

from Crypto.Cipher import AES


class AesOcb3Cipher:
    """AES-128/192/256-OCB3 (RFC 7253 / CAESAR High-Performance Winner)."""

    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(12), variant: Optional[str] = None, counter: int = 0):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-OCB3 key must be 16, 24, or 32 bytes")
        if not (1 <= len(nonce) <= 15):
            nonce = (nonce + bytes(12))[:12]
        self.key = key
        self.nonce = nonce
        self.variant = variant or f"AES-{len(key) * 8}-OCB3"

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        cipher = AES.new(self.key, AES.MODE_OCB, nonce=self.nonce, mac_len=16)
        if ad:
            cipher.update(ad)
        return cipher.encrypt_and_digest(plaintext)

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        cipher = AES.new(self.key, AES.MODE_OCB, nonce=self.nonce, mac_len=16)
        if ad:
            cipher.update(ad)
        return cipher.decrypt_and_verify(ciphertext, tag)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("AES-OCB3 ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
