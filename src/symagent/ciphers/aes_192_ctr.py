"""NIST SP 800-38A §6.5 AES-192-CTR Counter Mode."""
from __future__ import annotations

from typing import Optional
from Crypto.Cipher import AES


def aes_192_ctr_crypt(key: bytes, iv16: bytes, data: bytes) -> bytes:
    if len(key) != 24 or len(iv16) != 16:
        raise ValueError("AES-192-CTR requires 24B key and 16B initial counter block")
    ecb = AES.new(key, AES.MODE_ECB)
    ctr = int.from_bytes(iv16, "big")
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = ecb.encrypt(ctr.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        ctr = (ctr + 1) & ((1 << 128) - 1)
    return bytes(out)


class Aes192CtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "AES-192-CTR"

    def encrypt_hex(self, pt_hex: str) -> str:
        return aes_192_ctr_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return aes_192_ctr_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
