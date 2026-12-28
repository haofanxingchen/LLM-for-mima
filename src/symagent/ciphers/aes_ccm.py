"""Reference implementation of AES-CCM (NIST SP 800-38C / IETF RFC 3610).

Counter with CBC-MAC (CCM) authenticated encryption deployed in IEEE 802.11i
(WPA2), Bluetooth LE, Zigbee, and TLS 1.3 (AES-128-CCM).
"""

from __future__ import annotations

from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESCCM


class AesCcmCipher:
    """NIST SP 800-38C / RFC 3610 AES-CCM AEAD adapter for SymAgent."""

    block_bytes = 16

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
        tag_length: int = 16,
    ):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-CCM key must be 16, 24, or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.nonce = nonce if nonce else bytes(13)
        self.variant = variant or f"AES-{len(key) * 8}-CCM"
        # RFC 3610 Packet Vector #1 uses 8-byte tag if variant says CCM-8
        if "ccm-8" in self.variant.lower() or "ccm_8" in self.variant.lower():
            self.tag_length = 8
        else:
            self.tag_length = int(tag_length)
        self._aead = AESCCM(key, tag_length=self.tag_length)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        out = self._aead.encrypt(self.nonce, plaintext, aad or None)
        return out[: -self.tag_length], out[-self.tag_length :]

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return self._aead.decrypt(self.nonce, ciphertext + tag, aad or None)

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        return self._aead.encrypt(self.nonce, data, aad or None)

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        return self._aead.decrypt(self.nonce, data, aad or None)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
