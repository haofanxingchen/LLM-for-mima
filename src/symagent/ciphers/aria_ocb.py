"""RFC 7253 OCB3 Single-Pass AEAD Instantiated with Korean National Standard ARIA-128."""
from __future__ import annotations

from typing import Optional, Tuple

from .aria import AriaCipher
from .sm4_ocb import ocb3_decrypt_generic, ocb3_encrypt_generic


def aria_ocb_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    return ocb3_encrypt_generic(AriaCipher(key), nonce, plaintext, aad)


def aria_ocb_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    return ocb3_decrypt_generic(AriaCipher(key), nonce, ciphertext, tag, aad)


class AriaOcbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.nonce = nonce if 1 <= len(nonce) <= 15 else bytes(12)
        self.variant = variant or "ARIA-128-OCB3"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return aria_ocb_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return aria_ocb_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
