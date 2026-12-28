"""Reference implementation of SM4-GCM (IETF RFC 8998 — ShangMi Cipher Suites for TLS 1.3).

Combines GB/T 32907-2016 SM4 block cipher in GCTR mode with NIST SP 800-38D
GHASH over GF(2^128), matching RFC 8998 Appendix A.1 official test vector
bit-for-bit.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from .aes_gcm import ghash as _ghash
from .sm4 import Sm4Cipher


def _inc32(cb: bytes) -> bytes:
    ctr = (int.from_bytes(cb[12:], "big") + 1) & 0xFFFFFFFF
    return cb[:12] + ctr.to_bytes(4, "big")


def _gctr(cipher: Sm4Cipher, icb: bytes, data: bytes) -> bytes:
    out = bytearray()
    cb = icb
    for off in range(0, len(data), 16):
        ks = cipher.encrypt_block(cb)
        chunk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        cb = _inc32(cb)
    return bytes(out)


def sm4_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    """RFC 8998 / NIST SP 800-38D SM4-GCM authenticated encryption -> (ct, tag)."""
    sm4 = Sm4Cipher(key)
    h_int = int.from_bytes(sm4.encrypt_block(bytes(16)), "big")
    if len(nonce) == 12:
        j0 = nonce + b"\x00\x00\x00\x01"
    else:
        rem = len(nonce) % 16
        pad = nonce if rem == 0 else nonce + bytes(16 - rem)
        j0_int = _ghash(h_int, b"", pad + struct.pack(">QQ", 0, len(nonce) * 8))
        # Direct raw GHASH for non-96-bit IV per SP 800-38D
        from .ghash import ghash_raw
        j0 = ghash_raw(h_int.to_bytes(16, "big"), pad + bytes(8) + struct.pack(">Q", len(nonce) * 8))
    ct = _gctr(sm4, _inc32(j0), plaintext)
    s_int = _ghash(h_int, aad, ct)
    t_mask = int.from_bytes(sm4.encrypt_block(j0), "big")
    tag = (s_int ^ t_mask).to_bytes(16, "big")
    return ct, tag


def sm4_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    sm4 = Sm4Cipher(key)
    h_int = int.from_bytes(sm4.encrypt_block(bytes(16)), "big")
    if len(nonce) == 12:
        j0 = nonce + b"\x00\x00\x00\x01"
    else:
        from .ghash import ghash_raw
        rem = len(nonce) % 16
        pad = nonce if rem == 0 else nonce + bytes(16 - rem)
        j0 = ghash_raw(h_int.to_bytes(16, "big"), pad + bytes(8) + struct.pack(">Q", len(nonce) * 8))
    s_int = _ghash(h_int, aad, ciphertext)
    t_mask = int.from_bytes(sm4.encrypt_block(j0), "big")
    expected = (s_int ^ t_mask).to_bytes(16, "big")
    if expected != tag:
        raise ValueError("SM4-GCM authentication failed")
    return _gctr(sm4, _inc32(j0), ciphertext)


class Sm4GcmCipher:
    """RFC 8998 SM4-GCM AEAD adapter for SymAgent."""

    key_bytes = 16
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SM4-GCM requires a 16-byte key")
        self.key = key
        self.nonce = nonce if nonce else bytes(12)
        self.variant = variant or "SM4-GCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return sm4_gcm_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return sm4_gcm_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
