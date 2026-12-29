"""GOST R 34.13-2015 §5.4 Kuznyechik Cipher Feedback (CFB-128) Mode."""
from __future__ import annotations

from typing import Optional
from .kuznyechik import KuznyechikCipher


def kuznyechik_cfb_encrypt(key: bytes, iv16: bytes, plaintext: bytes) -> bytes:
    if len(iv16) != 16:
        raise ValueError("Kuznyechik-CFB requires a 16-byte IV")
    kc = KuznyechikCipher(key)
    reg = iv16
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        ks = kc.encrypt_block(reg)
        chunk = plaintext[off : off + 16]
        ct_chunk = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(ct_chunk)
        reg = ct_chunk if len(ct_chunk) == 16 else (reg[len(ct_chunk):] + ct_chunk)
    return bytes(out)


def kuznyechik_cfb_decrypt(key: bytes, iv16: bytes, ciphertext: bytes) -> bytes:
    if len(iv16) != 16:
        raise ValueError("Kuznyechik-CFB requires a 16-byte IV")
    kc = KuznyechikCipher(key)
    reg = iv16
    out = bytearray()
    for off in range(0, len(ciphertext), 16):
        ks = kc.encrypt_block(reg)
        chunk = ciphertext[off : off + 16]
        pt_chunk = bytes(a ^ b for a, b in zip(chunk, ks))
        out.extend(pt_chunk)
        reg = chunk if len(chunk) == 16 else (reg[len(chunk):] + chunk)
    return bytes(out)


class KuznyechikCfbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "Kuznyechik-CFB128"

    def encrypt_hex(self, pt_hex: str) -> str:
        return kuznyechik_cfb_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return kuznyechik_cfb_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
