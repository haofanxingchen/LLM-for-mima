"""Xoodyak-AEAD (NIST LWC Finalist Keyed Cyclist Mode over Xoodoo[12]).

Dedicated keyed Authenticated Encryption with Associated Data (AEAD) interface
for Daemen et al.'s NIST LWC Finalist Xoodyak (128-bit key, 128-bit nonce,
128-bit tag, R_kin=44 bytes, R_kout=24 bytes, full Cyclist domain separation
0x02/0x03/0x80/0x40), reusing SymAgent's verified Xoodoo[12] & Cyclist engine.
"""

from __future__ import annotations

from typing import Optional, Tuple

from .xoodyak import XoodyakCipher


def xoodyak_aead_encrypt(key16: bytes, nonce16: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    if len(key16) != 16 or len(nonce16) != 16:
        raise ValueError("Xoodyak-AEAD requires 16-byte key and 16-byte nonce")
    return XoodyakCipher(key16, nonce16, variant="Xoodyak-AEAD-128").seal(plaintext, aad)


def xoodyak_aead_decrypt(key16: bytes, nonce16: bytes, ciphertext: bytes, tag16: bytes, aad: bytes = b"") -> bytes:
    if len(key16) != 16 or len(nonce16) != 16:
        raise ValueError("Xoodyak-AEAD requires 16-byte key and 16-byte nonce")
    return XoodyakCipher(key16, nonce16, variant="Xoodyak-AEAD-128").open(ciphertext, tag16, aad)


class XoodyakAeadCipher:
    name = "Xoodyak-AEAD"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, aad: bytes = b"", counter: int = 0):
        if len(key) != 16:
            raise ValueError("Xoodyak-AEAD requires 16-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(range(16))
        self.variant = variant or "Xoodyak-AEAD-128"
        self.aad = bytes(aad)
        self._inner = XoodyakCipher(self.key, self.nonce, variant=self.variant)

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = self._inner.seal(pt, self.aad)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < 16:
            raise ValueError("ciphertext+tag must be at least 16 bytes")
        return self._inner.open(ct_tag[:-16], ct_tag[-16:], self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
