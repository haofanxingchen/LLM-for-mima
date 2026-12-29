"""GOST R 34.13-2015 §5.2 Magma 64-bit Counter Mode (CTR)."""
from __future__ import annotations

from typing import Optional

from .magma import MagmaCipher


def magma_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) == 4:
        ctr = int.from_bytes(iv + bytes(4), "big")
    elif len(iv) == 8:
        ctr = int.from_bytes(iv, "big")
    else:
        raise ValueError("Magma-CTR requires a 4-byte or 8-byte IV")
    mc = MagmaCipher(key)
    out = bytearray()
    mask = (1 << 64) - 1
    for off in range(0, len(data), 8):
        ks = mc.encrypt_block(ctr.to_bytes(8, "big"))
        chunk = data[off : off + 8]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


class MagmaCtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) in (4, 8) else bytes(8)
        self.variant = variant or "Magma-CTR"

    def encrypt_hex(self, pt_hex: str) -> str:
        return magma_ctr_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return magma_ctr_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
