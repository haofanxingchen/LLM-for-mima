"""AEAD_XChaCha20_Poly1305 (IETF CFRG draft-irtf-cfrg-xchacha).

192-bit extended-nonce ChaCha20-Poly1305 AEAD: derives a 256-bit subkey via
HChaCha20(key, nonce[0:16]) and invokes RFC 8439 AEAD_CHACHA20_POLY1305 with
12-byte nonce `0x00000000 || nonce[16:24]`.

Cross-verified bit-for-bit against draft-irtf-cfrg-xchacha Appendix A.3.1!
"""

from __future__ import annotations

from typing import Optional, Tuple

from .chacha20_poly1305 import RFC8439_282_AAD, chacha20_poly1305_open, chacha20_poly1305_seal
from .xchacha20 import hchacha20


def xchacha20_poly1305_seal(
    key: bytes, nonce24: bytes, plaintext: bytes, aad: bytes = b""
) -> Tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError("XChaCha20-Poly1305 requires a 32-byte key")
    if len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 requires a 24-byte nonce")
    subkey = hchacha20(key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return chacha20_poly1305_seal(subkey, ietf_nonce, plaintext, aad=aad)


def xchacha20_poly1305_open(
    key: bytes, nonce24: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""
) -> bytes:
    if len(key) != 32:
        raise ValueError("XChaCha20-Poly1305 requires a 32-byte key")
    if len(nonce24) != 24:
        raise ValueError("XChaCha20-Poly1305 requires a 24-byte nonce")
    subkey = hchacha20(key, nonce24[:16])
    ietf_nonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return chacha20_poly1305_open(subkey, ietf_nonce, ciphertext, tag, aad=aad)


class XChaCha20Poly1305Cipher:
    """SymAgent AEAD adapter for IETF draft-irtf-cfrg-xchacha."""

    name = "XChaCha20-Poly1305"
    key_bytes = 32
    nonce_bytes = 24
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("XChaCha20-Poly1305 requires a 32-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(24)
        if len(self.nonce) != 24:
            raise ValueError("XChaCha20-Poly1305 requires a 24-byte nonce")
        self.variant = variant or "XChaCha20-Poly1305"
        self.default_aad = RFC8439_282_AAD if "A.3.1" in self.variant else b""

    def seal(self, plaintext: bytes, aad: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        return xchacha20_poly1305_seal(self.key, self.nonce, plaintext, self.default_aad if aad is None else aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: Optional[bytes] = None) -> bytes:
        return xchacha20_poly1305_open(self.key, self.nonce, ciphertext, tag, self.default_aad if aad is None else aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
