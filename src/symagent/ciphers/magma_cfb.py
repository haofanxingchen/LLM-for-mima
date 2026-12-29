"""GOST R 34.13-2015 §5.4 Magma (64-bit Block) Cipher Feedback (CFB-64)."""
from __future__ import annotations

from typing import Optional
from .magma import MagmaCipher


def magma_cfb_encrypt(key: bytes, iv8: bytes, plaintext: bytes) -> bytes:
    if len(iv8) != 8:
        raise ValueError("Magma-CFB requires an 8-byte IV")
    mc = MagmaCipher(key)
    reg = iv8
    out = bytearray()
    for off in range(0, len(plaintext), 8):
        ks = mc.encrypt_block(reg)
        chunk = plaintext[off : off + 8]
        ct_chunk = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(ct_chunk)
        reg = ct_chunk if len(ct_chunk) == 8 else (reg[len(ct_chunk):] + ct_chunk)
    return bytes(out)


def magma_cfb_decrypt(key: bytes, iv8: bytes, ciphertext: bytes) -> bytes:
    if len(iv8) != 8:
        raise ValueError("Magma-CFB requires an 8-byte IV")
    mc = MagmaCipher(key)
    reg = iv8
    out = bytearray()
    for off in range(0, len(ciphertext), 8):
        ks = mc.encrypt_block(reg)
        chunk = ciphertext[off : off + 8]
        pt_chunk = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(pt_chunk)
        reg = chunk if len(chunk) == 8 else (reg[len(chunk):] + chunk)
    return bytes(out)


class MagmaCfbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 8 else bytes(8)
        self.variant = variant or "Magma-CFB64"

    def encrypt_hex(self, pt_hex: str) -> str:
        return magma_cfb_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return magma_cfb_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
