"""NIST SP 800-38A §F.5.5 Post-Quantum-Ready AES-256-CTR Mode."""
from __future__ import annotations

from typing import Optional

from Crypto.Cipher import AES


def aes_256_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(iv) != 16:
        raise ValueError("AES-256-CTR requires 32-byte key and 16-byte initial counter block")
    aes = AES.new(key, AES.MODE_ECB)
    ctr = int.from_bytes(iv, "big")
    mask = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = aes.encrypt(ctr.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


class Aes256CtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "AES-256-CTR"

    def encrypt_hex(self, pt_hex: str) -> str:
        return aes_256_ctr_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return aes_256_ctr_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
