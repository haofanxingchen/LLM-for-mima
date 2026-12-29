"""AES-IGE (Infinite Garble Extension — Campbell 1978 / Telegram MTProto 2.0).

Uses a 32-byte IV = (C_0 || P_0) and updates C_i = AES_K(P_i ^ C_{i-1}) ^ P_{i-1}.
Bi-directional error propagation without cryptographic authentication (requires external MAC/hash).
"""
from __future__ import annotations

from typing import Optional

from .aes import AesCipher


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_ige_encrypt(key: bytes, iv32: bytes, plaintext: bytes) -> bytes:
    if len(iv32) != 32:
        raise ValueError("AES-IGE requires a 32-byte IV (C0 || P0)")
    if len(plaintext) % 16 != 0:
        raise ValueError("AES-IGE plaintext must be a multiple of 16 bytes")
    aes = AesCipher(key)
    c_prev, p_prev = iv32[:16], iv32[16:]
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        p_i = plaintext[i : i + 16]
        c_i = _xor(aes.encrypt_block(_xor(p_i, c_prev)), p_prev)
        out.extend(c_i)
        c_prev, p_prev = c_i, p_i
    return bytes(out)


def aes_ige_decrypt(key: bytes, iv32: bytes, ciphertext: bytes) -> bytes:
    if len(iv32) != 32:
        raise ValueError("AES-IGE requires a 32-byte IV (C0 || P0)")
    if len(ciphertext) % 16 != 0:
        raise ValueError("AES-IGE ciphertext must be a multiple of 16 bytes")
    aes = AesCipher(key)
    c_prev, p_prev = iv32[:16], iv32[16:]
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        c_i = ciphertext[i : i + 16]
        p_i = _xor(aes.decrypt_block(_xor(c_i, p_prev)), c_prev)
        out.extend(p_i)
        c_prev, p_prev = c_i, p_i
    return bytes(out)


class AesIgeCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 32 else (nonce + bytes(32))[:32]
        self._variant = variant or "AES-128-IGE"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aes_ige_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return aes_ige_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
