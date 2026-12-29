"""SM4-CBC Cipher Block Chaining Mode (GB/T 17964-2021 / GM/T 0002).

Chinese national 128-bit block cipher SM4 operating in CBC mode:
C_i = SM4_K(P_i ^ C_{i-1}), C_0 = IV. Cross-verified bit-for-bit against
OpenSSL / ``cryptography.hazmat`` SM4-CBC.
"""

from __future__ import annotations

from typing import Optional

from .sm4 import Sm4Cipher


def sm4_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-CBC requires a 16-byte IV")
    if len(plaintext) % 16 != 0:
        raise ValueError("SM4-CBC plaintext must be a multiple of 16 bytes")
    sm4 = Sm4Cipher(key)
    prev = bytes(iv)
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        blk = bytes(a ^ b for a, b in zip(plaintext[off : off + 16], prev))
        prev = sm4.encrypt_block(blk)
        out.extend(prev)
    return bytes(out)


def sm4_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-CBC requires a 16-byte IV")
    if len(ciphertext) % 16 != 0:
        raise ValueError("SM4-CBC ciphertext must be a multiple of 16 bytes")
    sm4 = Sm4Cipher(key)
    prev = bytes(iv)
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        c_blk = ciphertext[off : off + 16]
        p_blk = bytes(a ^ b for a, b in zip(sm4.decrypt_block(c_blk), prev))
        out.extend(p_blk)
        prev = c_blk
    return bytes(out)


class Sm4CbcCipher:
    name = "SM4-CBC"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or "SM4-128-CBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return sm4_cbc_encrypt(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return sm4_cbc_decrypt(self.key, self.iv, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
