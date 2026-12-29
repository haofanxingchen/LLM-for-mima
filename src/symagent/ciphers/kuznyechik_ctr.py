"""GOST R 34.13-2015 §5.2 Kuznyechik Counter Mode (CTR)."""
from __future__ import annotations

from typing import Optional

from .kuznyechik import KuznyechikCipher


def kuznyechik_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) == 8:
        ctr = int.from_bytes(iv + bytes(8), "big")
    elif len(iv) == 16:
        ctr = int.from_bytes(iv, "big")
    else:
        raise ValueError("Kuznyechik-CTR requires an 8-byte or 16-byte IV")
    kc = KuznyechikCipher(key)
    out = bytearray()
    mask = (1 << 128) - 1
    for off in range(0, len(data), 16):
        ks = kc.encrypt_block(ctr.to_bytes(16, "big"))
        chunk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


class KuznyechikCtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) in (8, 16) else bytes(16)
        self.variant = variant or "Kuznyechik-CTR"

    def encrypt_hex(self, pt_hex: str) -> str:
        return kuznyechik_ctr_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return kuznyechik_ctr_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
