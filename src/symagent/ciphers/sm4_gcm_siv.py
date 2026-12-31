"""Reference implementation of SM4-GCM-SIV (GB/T 32907 SM4 + RFC 8452 POLYVAL Nonce-Misuse-Resistant AEAD).

Combines Chinese National Standard SM4 (128-bit block/key, 32 rounds) with RFC 8452
per-nonce key derivation and GF(2^128) POLYVAL synthetic IV authentication.
"""
from __future__ import annotations

import struct
from typing import Optional, Tuple

from .aes_gcm_siv import _pad16, polyval
from .sm4 import Sm4Cipher


class Sm4GcmSivCipher:
    """SM4-128-GCM-SIV Nonce Misuse-Resistant AEAD (16B key, 12B nonce, 16B tag)."""

    key_sizes = (16,)
    nonce_sizes = (12,)
    block_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("SM4-GCM-SIV requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(12)
        if len(self.nonce) != 12:
            raise ValueError("SM4-GCM-SIV requires a 12-byte nonce")
        self.variant = variant or "SM4-128-GCM-SIV"
        self.counter = counter
        self._base_sm4 = Sm4Cipher(self.key)

    def _derive_keys(self) -> Tuple[bytes, bytes]:
        blocks = [self._base_sm4.encrypt_block(struct.pack("<I", i) + self.nonce)[:8] for i in range(4)]
        return blocks[0] + blocks[1], blocks[2] + blocks[3]

    def _ctr_crypt(self, enc_sm4: Sm4Cipher, tag: bytes, data: bytes) -> bytes:
        ctr_block = bytearray(tag)
        ctr_block[15] |= 0x80
        ctr = struct.unpack_from("<I", ctr_block, 0)[0]
        tail = bytes(ctr_block[4:])
        out = bytearray()
        for i in range(0, len(data), 16):
            ks = enc_sm4.encrypt_block(struct.pack("<I", ctr) + tail)
            chunk = data[i : i + 16]
            out.extend(a ^ b for a, b in zip(chunk, ks))
            ctr = (ctr + 1) & 0xFFFFFFFF
        return bytes(out)

    def _compute_tag(self, auth_key: bytes, enc_sm4: Sm4Cipher, plaintext: bytes, aad: bytes) -> bytes:
        len_block = struct.pack("<QQ", len(aad) * 8, len(plaintext) * 8)
        s = polyval(auth_key, _pad16(aad) + _pad16(plaintext) + len_block)
        xored = bytearray(s)
        for i in range(12):
            xored[i] ^= self.nonce[i]
        xored[15] &= 0x7F
        return enc_sm4.encrypt_block(bytes(xored))

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        auth_key, enc_key = self._derive_keys()
        enc_sm4 = Sm4Cipher(enc_key)
        tag = self._compute_tag(auth_key, enc_sm4, plaintext, aad)
        ct = self._ctr_crypt(enc_sm4, tag, plaintext)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        if len(tag) != 16:
            raise ValueError("SM4-GCM-SIV tag must be 16 bytes")
        auth_key, enc_key = self._derive_keys()
        enc_sm4 = Sm4Cipher(enc_key)
        pt = self._ctr_crypt(enc_sm4, tag, ciphertext)
        expected = self._compute_tag(auth_key, enc_sm4, pt, aad)
        if expected != tag:
            raise ValueError("SM4-GCM-SIV authentication tag mismatch")
        return pt

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("SM4-GCM-SIV ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["Sm4GcmSivCipher"]
