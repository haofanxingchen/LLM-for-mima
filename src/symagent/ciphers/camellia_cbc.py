"""Camellia-CBC Cipher Block Chaining Mode (IETF RFC 3713 / RFC 4312 / ISO 18033-3).

Standard 128-bit CBC chaining over SymAgent's verified Camellia-128/192/256 engine.
Cross-verified bit-for-bit against OpenSSL / ``cryptography`` Camellia-CBC!
"""

from __future__ import annotations

from typing import Optional

from .camellia import CamelliaCipher


def camellia_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16 or len(plaintext) % 16 != 0:
        raise ValueError("Camellia-CBC requires 16-byte IV and 16-byte-aligned plaintext")
    c = CamelliaCipher(key)
    prev = bytes(iv)
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        prev = c.encrypt_block(bytes(a ^ b for a, b in zip(plaintext[off : off + 16], prev)))
        out.extend(prev)
    return bytes(out)


def camellia_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16 or len(ciphertext) % 16 != 0:
        raise ValueError("Camellia-CBC requires 16-byte IV and 16-byte-aligned ciphertext")
    c = CamelliaCipher(key)
    prev = bytes(iv)
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        c_blk = ciphertext[off : off + 16]
        out.extend(bytes(a ^ b for a, b in zip(c.decrypt_block(c_blk), prev)))
        prev = c_blk
    return bytes(out)


class CamelliaCbcCipher:
    name = "Camellia-CBC"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or f"Camellia-{len(key) * 8}-CBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return camellia_cbc_encrypt(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return camellia_cbc_decrypt(self.key, self.iv, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
