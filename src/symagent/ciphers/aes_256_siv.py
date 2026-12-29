"""IETF RFC 5297 AES-SIV-512 (Dual AES-256 Key) Deterministic Misuse-Resistant AEAD."""
from __future__ import annotations

from typing import Optional, Sequence, Tuple
from .aes_siv import aes_siv_decrypt, aes_siv_encrypt


def aes_256_siv_encrypt(key64: bytes, plaintext: bytes, ad_list: Sequence[bytes] = ()) -> Tuple[bytes, bytes]:
    if len(key64) != 64:
        raise ValueError("AES-256-SIV (AES-SIV-512) requires a 64-byte key K1||K2")
    return aes_siv_encrypt(key64, plaintext, ad_list)


def aes_256_siv_decrypt(key64: bytes, v: bytes, ciphertext: bytes, ad_list: Sequence[bytes] = ()) -> bytes:
    if len(key64) != 64:
        raise ValueError("AES-256-SIV (AES-SIV-512) requires a 64-byte key K1||K2")
    return aes_siv_decrypt(key64, v, ciphertext, ad_list)


class Aes256SivCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.nonce = bytes(nonce)
        self.variant = variant or "AES-SIV-512"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        ads = [x for x in (aad, self.nonce) if x]
        v, ct = aes_256_siv_encrypt(self.key, plaintext, ads)
        return ct, v

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        ads = [x for x in (aad, self.nonce) if x]
        return aes_256_siv_decrypt(self.key, tag, ciphertext, ads)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, v = self.seal(bytes.fromhex(pt_hex))
        return (v + ct).hex()

    def decrypt_hex(self, v_ct_hex: str) -> str:
        raw = bytes.fromhex(v_ct_hex)
        return self.open(raw[16:], raw[:16]).hex()
