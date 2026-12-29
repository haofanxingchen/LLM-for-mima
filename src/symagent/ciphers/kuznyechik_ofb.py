"""GOST R 34.13-2015 §5.3 Kuznyechik Output Feedback (OFB) Mode."""
from __future__ import annotations

from typing import Optional
from .kuznyechik import KuznyechikCipher


def kuznyechik_ofb_crypt(key: bytes, iv16: bytes, data: bytes) -> bytes:
    if len(iv16) != 16:
        raise ValueError("Kuznyechik-OFB requires a 16-byte IV")
    kc = KuznyechikCipher(key)
    reg = iv16
    out = bytearray()
    for off in range(0, len(data), 16):
        reg = kc.encrypt_block(reg)
        out.extend(a ^ b for a, b in zip(data[off : off + 16], reg))
    return bytes(out)


class KuznyechikOfbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "Kuznyechik-OFB"

    def encrypt_hex(self, pt_hex: str) -> str:
        return kuznyechik_ofb_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return kuznyechik_ofb_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
