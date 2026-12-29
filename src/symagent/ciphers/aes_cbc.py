"""AES-CBC Cipher Block Chaining Mode (NIST SP 800-38A Section 6.2).

Standard 128-bit chained confidentiality mode: C_i = AES_K(P_i ^ C_{i-1}), C_0 = IV.
Cross-verified bit-for-bit against NIST SP 800-38A Appendix F.2.1 and
PyCryptodome ``AES.MODE_CBC``.
"""

from __future__ import annotations

from typing import Optional

from .aes import AesCipher


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-CBC requires a 16-byte IV")
    if len(plaintext) % 16 != 0:
        raise ValueError("AES-CBC plaintext must be a multiple of 16 bytes")
    aes = AesCipher(key)
    prev = bytes(iv)
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        blk = bytes(a ^ b for a, b in zip(plaintext[off : off + 16], prev))
        prev = aes.encrypt_block(blk)
        out.extend(prev)
    return bytes(out)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-CBC requires a 16-byte IV")
    if len(ciphertext) % 16 != 0:
        raise ValueError("AES-CBC ciphertext must be a multiple of 16 bytes")
    aes = AesCipher(key)
    prev = bytes(iv)
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        c_blk = ciphertext[off : off + 16]
        p_blk = bytes(a ^ b for a, b in zip(aes.decrypt_block(c_blk), prev))
        out.extend(p_blk)
        prev = c_blk
    return bytes(out)


class AesCbcCipher:
    name = "AES-CBC"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or f"AES-{len(key) * 8}-CBC"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aes_cbc_encrypt(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return aes_cbc_decrypt(self.key, self.iv, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
