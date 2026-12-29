"""GOST R 34.13-2015 §5.5 Magma (64-bit Block) Cipher Block Chaining (CBC)."""
from __future__ import annotations

from typing import Optional
from .magma import MagmaCipher


def magma_cbc_encrypt(key: bytes, iv8: bytes, plaintext: bytes) -> bytes:
    if len(iv8) != 8 or len(plaintext) % 8 != 0:
        raise ValueError("Magma-CBC requires 8B IV and 8B-aligned plaintext")
    mc = MagmaCipher(key)
    prev = iv8
    out = bytearray()
    for off in range(0, len(plaintext), 8):
        x = bytes(a ^ b for a, b in zip(plaintext[off : off + 8], prev))
        prev = mc.encrypt_block(x)
        out.extend(prev)
    return bytes(out)


def magma_cbc_decrypt(key: bytes, iv8: bytes, ciphertext: bytes) -> bytes:
    if len(iv8) != 8 or len(ciphertext) % 8 != 0:
        raise ValueError("Magma-CBC requires 8B IV and 8B-aligned ciphertext")
    mc = MagmaCipher(key)
    prev = iv8
    out = bytearray()
    for off in range(0, len(ciphertext), 8):
        blk = ciphertext[off : off + 8]
        dec = mc.decrypt_block(blk)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return bytes(out)


class MagmaCbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 8 else bytes(8)
        self.variant = variant or "Magma-CBC"

    def encrypt_hex(self, pt_hex: str) -> str:
        return magma_cbc_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return magma_cbc_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
