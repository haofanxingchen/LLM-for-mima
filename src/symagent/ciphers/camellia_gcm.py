"""Camellia-GCM (RFC 6367 / ISO/IEC 18033-3 + NIST SP 800-38D) AEAD.

Pure-Python Galois/Counter Mode instantiated with SymAgent's verified
Camellia-128/192/256 block cipher and bit-reflected GF(2^128) GHASH.
"""

from __future__ import annotations

import struct
from typing import Tuple

from .camellia import CamelliaCipher
from .ghash import ghash_raw


def _inc32(ctr: bytes) -> bytes:
    prefix, c = ctr[:12], struct.unpack(">I", ctr[12:])[0]
    return prefix + struct.pack(">I", (c + 1) & 0xFFFFFFFF)


def _gcm_encrypt_with_cipher(blk_cipher, iv: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    h = blk_cipher.encrypt_block(bytes(16))
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        rem = (-len(iv)) % 16
        j0 = ghash_raw(h, iv + bytes(rem + 8) + struct.pack(">Q", len(iv) * 8))
    ctr = _inc32(j0)
    ct = bytearray()
    for off in range(0, len(plaintext), 16):
        ks = blk_cipher.encrypt_block(ctr)
        blk = plaintext[off : off + 16]
        ct.extend(a ^ b for a, b in zip(blk, ks))
        ctr = _inc32(ctr)
    ct_bytes = bytes(ct)
    pad_a = (-len(aad)) % 16
    pad_c = (-len(ct_bytes)) % 16
    ghash_in = aad + bytes(pad_a) + ct_bytes + bytes(pad_c) + struct.pack(">QQ", len(aad) * 8, len(ct_bytes) * 8)
    s = ghash_raw(h, ghash_in)
    e_j0 = blk_cipher.encrypt_block(j0)
    tag = bytes(a ^ b for a, b in zip(s, e_j0))
    return ct_bytes, tag


def _gcm_decrypt_with_cipher(blk_cipher, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    h = blk_cipher.encrypt_block(bytes(16))
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        rem = (-len(iv)) % 16
        j0 = ghash_raw(h, iv + bytes(rem + 8) + struct.pack(">Q", len(iv) * 8))
    pad_a = (-len(aad)) % 16
    pad_c = (-len(ciphertext)) % 16
    ghash_in = aad + bytes(pad_a) + ciphertext + bytes(pad_c) + struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)
    s = ghash_raw(h, ghash_in)
    e_j0 = blk_cipher.encrypt_block(j0)
    expected = bytes(a ^ b for a, b in zip(s, e_j0))
    if expected != tag:
        raise ValueError("GCM authentication tag mismatch")
    ctr = _inc32(j0)
    pt = bytearray()
    for off in range(0, len(ciphertext), 16):
        ks = blk_cipher.encrypt_block(ctr)
        blk = ciphertext[off : off + 16]
        pt.extend(a ^ b for a, b in zip(blk, ks))
        ctr = _inc32(ctr)
    return bytes(pt)


def camellia_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    return _gcm_encrypt_with_cipher(CamelliaCipher(key), iv, plaintext, aad)


def camellia_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    return _gcm_decrypt_with_cipher(CamelliaCipher(key), iv, ciphertext, tag, aad)


class CamelliaGcmCipher:
    name = "Camellia-GCM"

    def __init__(self, key: bytes, *, variant: str = "Camellia-128-GCM", iv: bytes | None = None, aad: bytes = b""):
        if len(key) not in (16, 24, 32):
            raise ValueError("Camellia-GCM requires 128/192/256-bit key")
        self.key = bytes(key)
        self.variant = variant
        self.iv = bytes(iv) if iv is not None else bytes(12)
        self.aad = bytes(aad)

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = camellia_gcm_encrypt(self.key, self.iv, pt, self.aad)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < 16:
            raise ValueError("ciphertext+tag must be at least 16 bytes")
        return camellia_gcm_decrypt(self.key, self.iv, ct_tag[:-16], ct_tag[-16:], self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
