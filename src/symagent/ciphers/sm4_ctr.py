"""SM4-CTR Counter Mode (GB/T 17964-2021 / GM/T 0002).

Parallelizable stream encryption over Chinese national block cipher SM4:
C_i = P_i ^ SM4_K((T_0 + i) mod 2^128). Cross-verified against ``cryptography`` SM4-CTR.
"""

from __future__ import annotations

from typing import Optional

from .sm4 import Sm4Cipher


def sm4_ctr_crypt(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    if len(initial_counter) != 16:
        raise ValueError("SM4-CTR requires a 16-byte initial counter block")
    sm4 = Sm4Cipher(key)
    ctr = int.from_bytes(initial_counter, "big")
    mask128 = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = sm4.encrypt_block(ctr.to_bytes(16, "big"))
        blk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr = (ctr + 1) & mask128
    return bytes(out)


class Sm4CtrCipher:
    name = "SM4-CTR"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.icb = bytes(nonce) if nonce else counter.to_bytes(16, "big")
        self.variant = variant or "SM4-128-CTR"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return sm4_ctr_crypt(self.key, self.icb, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return sm4_ctr_crypt(self.key, self.icb, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
