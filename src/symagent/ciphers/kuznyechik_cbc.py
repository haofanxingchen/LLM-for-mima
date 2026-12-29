"""GOST R 34.13-2015 §5.5 Kuznyechik Cipher Block Chaining (CBC)."""
from __future__ import annotations

from typing import Optional

from .kuznyechik import KuznyechikCipher


def kuznyechik_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16 or len(data) % 16 != 0:
        raise ValueError("Kuznyechik-CBC requires 16-byte IV and block-aligned data")
    kc = KuznyechikCipher(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(data), 16):
        x = bytes(a ^ b for a, b in zip(data[off : off + 16], prev))
        prev = kc.encrypt_block(x)
        out.extend(prev)
    return bytes(out)


def kuznyechik_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16 or len(data) % 16 != 0:
        raise ValueError("Kuznyechik-CBC requires 16-byte IV and block-aligned data")
    kc = KuznyechikCipher(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(data), 16):
        blk = data[off : off + 16]
        dec = kc.decrypt_block(blk)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return bytes(out)


class KuznyechikCbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "Kuznyechik-CBC"

    def encrypt_hex(self, pt_hex: str) -> str:
        return kuznyechik_cbc_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return kuznyechik_cbc_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
