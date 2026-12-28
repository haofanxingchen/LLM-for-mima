"""ARIA-CCM Authenticated Encryption Mode (KS X 1213 / RFC 6209 / SP 800-38C).

Counter with CBC-MAC (CCM) instantiated over SymAgent's verified ARIA-128/256
Korean national standard block cipher (12-byte nonce, 16-byte tag).
"""

from __future__ import annotations

from typing import Optional, Tuple

from .aria import AriaCipher
from .sm4_ccm import _ccm_cbc_mac, _ccm_ctr


def aria_ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"", *, tag_len: int = 16) -> Tuple[bytes, bytes]:
    c = AriaCipher(key)
    t = _ccm_cbc_mac(c, nonce, plaintext, aad, tag_len)
    s0 = _ccm_ctr(c, nonce, bytes(tag_len), 0)
    tag = bytes(a ^ b for a, b in zip(t, s0))
    ct = _ccm_ctr(c, nonce, plaintext, 1)
    return ct, tag


def aria_ccm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    c = AriaCipher(key)
    tag_len = len(tag)
    pt = _ccm_ctr(c, nonce, ciphertext, 1)
    t = _ccm_cbc_mac(c, nonce, pt, aad, tag_len)
    s0 = _ccm_ctr(c, nonce, bytes(tag_len), 0)
    expected = bytes(a ^ b for a, b in zip(t, s0))
    if expected != tag:
        raise ValueError("ARIA-CCM authentication tag mismatch")
    return pt


class AriaCcmCipher:
    name = "ARIA-CCM"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(12)
        self.variant = variant or "ARIA-128-CCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return aria_ccm_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return aria_ccm_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
