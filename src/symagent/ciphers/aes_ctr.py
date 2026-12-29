"""AES-CTR Counter Mode (NIST SP 800-38A Section 6.5).

Parallelizable stream mode over AES: C_i = P_i ^ AES_K(T_i) with 128-bit
big-endian incrementing counter block T_i = (T_0 + i) mod 2^128.
Cross-verified bit-for-bit against NIST SP 800-38A Appendix F.5.1 and
PyCryptodome ``AES.MODE_CTR``.
"""

from __future__ import annotations

from typing import Optional

from .aes import AesCipher


def aes_ctr_crypt(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    if len(initial_counter) != 16:
        raise ValueError("AES-CTR requires a 16-byte initial counter block")
    aes = AesCipher(key)
    ctr = int.from_bytes(initial_counter, "big")
    mask128 = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = aes.encrypt_block(ctr.to_bytes(16, "big"))
        blk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr = (ctr + 1) & mask128
    return bytes(out)


class AesCtrCipher:
    name = "AES-CTR"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.icb = bytes(nonce) if nonce else counter.to_bytes(16, "big")
        self.variant = variant or f"AES-{len(key) * 8}-CTR"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aes_ctr_crypt(self.key, self.icb, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return aes_ctr_crypt(self.key, self.icb, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
