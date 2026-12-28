"""Camellia-CCM Authenticated Encryption Mode (ISO/IEC 19772 / RFC 5528 / SP 800-38C).

Counter with CBC-MAC (CCM) instantiated over SymAgent's verified Camellia-128/256
block cipher (12-byte nonce, 16-byte tag), reusing the verified RFC 3610 CCM core.
"""

from __future__ import annotations

from typing import Optional, Tuple

from .camellia import CamelliaCipher
from .sm4_ccm import _ccm_cbc_mac, _ccm_ctr


def camellia_ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"", *, tag_len: int = 16) -> Tuple[bytes, bytes]:
    c = CamelliaCipher(key)
    t = _ccm_cbc_mac(c, nonce, plaintext, aad, tag_len)
    s0 = _ccm_ctr(c, nonce, bytes(tag_len), 0)
    tag = bytes(a ^ b for a, b in zip(t, s0))
    ct = _ccm_ctr(c, nonce, plaintext, 1)
    return ct, tag


def camellia_ccm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    c = CamelliaCipher(key)
    tag_len = len(tag)
    pt = _ccm_ctr(c, nonce, ciphertext, 1)
    t = _ccm_cbc_mac(c, nonce, pt, aad, tag_len)
    s0 = _ccm_ctr(c, nonce, bytes(tag_len), 0)
    expected = bytes(a ^ b for a, b in zip(t, s0))
    if expected != tag:
        raise ValueError("Camellia-CCM authentication tag mismatch")
    return pt


class CamelliaCcmCipher:
    name = "Camellia-CCM"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(12)
        self.variant = variant or "Camellia-128-CCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return camellia_ccm_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return camellia_ccm_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
