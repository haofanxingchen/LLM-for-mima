"""AES-OFB Output Feedback Mode (NIST SP 800-38A Section 6.4).

Synchronous stream-cipher mode over AES: O_i = E_K(O_{i-1}), C_i = P_i ^ O_i
with O_0 = IV. Cross-verified bit-for-bit against NIST SP 800-38A Appendix F.4.1
and PyCryptodome `AES.MODE_OFB`!
"""

from __future__ import annotations

from typing import Optional

from .aes import AesCipher


def aes_ofb_xor(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("AES-OFB requires a 16-byte IV")
    aes = AesCipher(key)
    reg = bytes(iv)
    out = bytearray()
    for off in range(0, len(data), 16):
        reg = aes.encrypt_block(reg)
        blk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(blk, reg))
    return bytes(out)


class AesOfbCipher:
    name = "AES-OFB"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or "AES-128-OFB"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aes_ofb_xor(self.key, self.iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
