"""AES-CFB128 Cipher Feedback Mode (NIST SP 800-38A Section 6.3).

Self-synchronizing stream-cipher mode over AES: C_i = P_i ^ E_K(C_{i-1}) with
C_0 = IV. Cross-verified bit-for-bit against NIST SP 800-38A Appendix F.3.13
and PyCryptodome `AES.MODE_CFB(..., segment_size=128)`!
"""

from __future__ import annotations

from typing import Optional

from .aes import AesCipher


def aes_cfb128_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-CFB128 requires a 16-byte IV")
    aes = AesCipher(key)
    reg = bytes(iv)
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        blk = plaintext[off : off + 16]
        ks = aes.encrypt_block(reg)
        c_blk = bytes(a ^ b for a, b in zip(blk, ks))
        out.extend(c_blk)
        reg = c_blk if len(c_blk) == 16 else (reg[len(c_blk):] + c_blk)
    return bytes(out)


def aes_cfb128_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-CFB128 requires a 16-byte IV")
    aes = AesCipher(key)
    reg = bytes(iv)
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        c_blk = ciphertext[off : off + 16]
        ks = aes.encrypt_block(reg)
        p_blk = bytes(a ^ b for a, b in zip(c_blk, ks))
        out.extend(p_blk)
        reg = c_blk if len(c_blk) == 16 else (reg[len(c_blk):] + c_blk)
    return bytes(out)


class AesCfbCipher:
    name = "AES-CFB128"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or "AES-128-CFB128"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aes_cfb128_encrypt(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return aes_cfb128_decrypt(self.key, self.iv, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
