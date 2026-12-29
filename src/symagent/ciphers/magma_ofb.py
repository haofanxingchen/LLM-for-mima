"""GOST R 34.13-2015 §5.3 Magma (64-bit Block) Output Feedback (OFB)."""
from __future__ import annotations

from typing import Optional
from .magma import MagmaCipher


def magma_ofb_crypt(key: bytes, iv8: bytes, data: bytes) -> bytes:
    if len(iv8) != 8:
        raise ValueError("Magma-OFB requires an 8-byte IV")
    mc = MagmaCipher(key)
    reg = iv8
    out = bytearray()
    for off in range(0, len(data), 8):
        reg = mc.encrypt_block(reg)
        out.extend(a ^ b for a, b in zip(data[off : off + 8], reg))
    return bytes(out)


class MagmaOfbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 8 else bytes(8)
        self.variant = variant or "Magma-OFB"

    def encrypt_hex(self, pt_hex: str) -> str:
        return magma_ofb_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return magma_ofb_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
