"""SM4-CFB128 Cipher Feedback Mode (GB/T 17964-2021 / GM/T 0002).

Chinese national block cipher SM4 operating in 128-bit Cipher Feedback (CFB) mode
with full self-synchronization property: C_i = P_i ^ SM4_K(C_{i-1}), C_0 = IV.
"""

from __future__ import annotations

from typing import Optional

from .sm4 import Sm4Cipher


def sm4_cfb128_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-CFB128 requires a 16-byte IV")
    sm4 = Sm4Cipher(key)
    reg = bytes(iv)
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        blk = plaintext[off : off + 16]
        ks = sm4.encrypt_block(reg)
        c_blk = bytes(a ^ b for a, b in zip(blk, ks))
        out.extend(c_blk)
        reg = c_blk if len(c_blk) == 16 else (reg[len(c_blk):] + c_blk)
    return bytes(out)


def sm4_cfb128_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-CFB128 requires a 16-byte IV")
    sm4 = Sm4Cipher(key)
    reg = bytes(iv)
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        c_blk = ciphertext[off : off + 16]
        ks = sm4.encrypt_block(reg)
        p_blk = bytes(a ^ b for a, b in zip(c_blk, ks))
        out.extend(p_blk)
        reg = c_blk if len(c_blk) == 16 else (reg[len(c_blk):] + c_blk)
    return bytes(out)


class Sm4CfbCipher:
    name = "SM4-CFB128"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or "SM4-128-CFB128"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return sm4_cfb128_encrypt(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return sm4_cfb128_decrypt(self.key, self.iv, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
