"""SM4-OFB Output Feedback Mode (GB/T 17964-2021 / GM/T 0002).

Synchronous keystream mode over SM4: O_i = SM4_K(O_{i-1}), O_0 = IV, C_i = P_i ^ O_i.
Cross-verified bit-for-bit against ``cryptography`` SM4-OFB.
"""

from __future__ import annotations

from typing import Optional

from .sm4 import Sm4Cipher


def sm4_ofb_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-OFB requires a 16-byte IV")
    sm4 = Sm4Cipher(key)
    reg = bytes(iv)
    out = bytearray()
    for off in range(0, len(data), 16):
        reg = sm4.encrypt_block(reg)
        blk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(blk, reg))
    return bytes(out)


class Sm4OfbCipher:
    name = "SM4-OFB"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or "SM4-128-OFB"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return sm4_ofb_crypt(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return sm4_ofb_crypt(self.key, self.iv, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
