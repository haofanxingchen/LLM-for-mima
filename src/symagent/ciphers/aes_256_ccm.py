"""NIST SP 800-38C / RFC 3610 Post-Quantum-Ready AES-256-CCM Authenticated Encryption."""
from __future__ import annotations

from typing import Optional, Tuple
from Crypto.Cipher import AES


def aes_256_ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"", mac_len: int = 16) -> Tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError("AES-256-CCM requires a 32-byte key")
    cipher = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=mac_len)
    if aad:
        cipher.update(aad)
    return cipher.encrypt_and_digest(plaintext)


def aes_256_ccm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256-CCM requires a 32-byte key")
    cipher = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=len(tag))
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


class Aes256CcmCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.nonce = nonce if 7 <= len(nonce) <= 13 else bytes(12)
        self.variant = variant or "AES-256-CCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return aes_256_ccm_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return aes_256_ccm_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
