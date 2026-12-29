"""Blowfish-CTR (64-Bit Legacy Counter Mode — Sweet32 2^32 Birthday Contrast)."""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import Blowfish


def blowfish_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 8:
        raise ValueError("Blowfish-CTR requires 8-byte initial counter block")
    bf = Blowfish.new(key, Blowfish.MODE_ECB)
    ctr = int.from_bytes(iv, "big")
    mask = (1 << 64) - 1
    out = bytearray()
    for off in range(0, len(data), 8):
        ks = bf.encrypt(ctr.to_bytes(8, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 8], ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


class BlowfishCtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 8 else bytes(8)
        self.variant = variant or "Blowfish-CTR"

    def encrypt_hex(self, pt_hex: str) -> str:
        return blowfish_ctr_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return blowfish_ctr_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
