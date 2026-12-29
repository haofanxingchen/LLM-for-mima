"""AES-PCBC (Propagating Cipher Block Chaining — Kerberos v4 Historical Mode).

Updates C_i = AES_K(P_i ^ P_{i-1} ^ C_{i-1}). Historically intended for combined confidentiality and
error propagation, but swapping two adjacent ciphertext blocks cancels out in P_{i+2} (Kohl 1989).
"""
from __future__ import annotations

from typing import Optional

from .aes import AesCipher


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_pcbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-PCBC requires a 16-byte IV")
    if len(plaintext) % 16 != 0:
        raise ValueError("AES-PCBC plaintext must be a multiple of 16 bytes")
    aes = AesCipher(key)
    mask = iv
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        p_i = plaintext[i : i + 16]
        c_i = aes.encrypt_block(_xor(p_i, mask))
        out.extend(c_i)
        mask = _xor(p_i, c_i)
    return bytes(out)


def aes_pcbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-PCBC requires a 16-byte IV")
    if len(ciphertext) % 16 != 0:
        raise ValueError("AES-PCBC ciphertext must be a multiple of 16 bytes")
    aes = AesCipher(key)
    mask = iv
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        c_i = ciphertext[i : i + 16]
        p_i = _xor(aes.decrypt_block(c_i), mask)
        out.extend(p_i)
        mask = _xor(p_i, c_i)
    return bytes(out)


class AesPcbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 16 else bytes(16)
        self._variant = variant or "AES-128-PCBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aes_pcbc_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return aes_pcbc_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
