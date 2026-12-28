"""Kuznyechik-MGM (IETF RFC 9058 / GOST R 34.13-2018 Multilinear Galois Mode).

Official Russian GOST / IETF RFC 9058 AEAD mode pairing 10-round 256-bit
Kuznyechik with Multilinear Galois Mode (MGM):
  - Standard (non-reflected) GF(2^128) polynomial multiplication mod x^128+x^7+x^2+x+1
  - Fresh encrypted authentication keys H_i = E_K(Z_i) per block (eliminating
    GCM's single static subkey H polynomial root vulnerability!)
  - Encryption counter increments right 64-bit half; auth counter increments left 64-bit half.
"""

from __future__ import annotations

import struct
from typing import Tuple

from .kuznyechik import KuznyechikCipher


def _gf128_mul_mgm(a: int, b: int) -> int:
    """RFC 9058 Section 4.1 non-reflected GF(2^128) multiplication mod x^128+x^7+x^2+x+1."""
    res = 0
    v = a
    for i in range(128):
        if (b >> i) & 1:
            res ^= v
        carry = (v >> 127) & 1
        v = ((v << 1) & ((1 << 128) - 1)) ^ (0x87 if carry else 0)
    return res


def _inc_right64(blk16: bytes) -> bytes:
    hi, lo = struct.unpack(">QQ", blk16)
    return struct.pack(">QQ", hi, (lo + 1) & 0xFFFFFFFFFFFFFFFF)


def _inc_left64(blk16: bytes) -> bytes:
    hi, lo = struct.unpack(">QQ", blk16)
    return struct.pack(">QQ", (hi + 1) & 0xFFFFFFFFFFFFFFFF, lo)


def _mgm_tag(kuz: KuznyechikCipher, nonce16: bytes, aad: bytes, ct: bytes) -> bytes:
    # Z_1 = E_K(1 || nonce[1..127]) (MSB set to 1 per RFC 9058 Section 4.2)
    n_auth = bytes([nonce16[0] | 0x80]) + nonce16[1:]
    z = kuz.encrypt_block(n_auth)
    acc = 0

    def _absorb(buf: bytes) -> None:
        nonlocal z, acc
        for off in range(0, len(buf), 16):
            chunk = buf[off : off + 16]
            if len(chunk) < 16:
                chunk = chunk + bytes(16 - len(chunk))
            h_i = int.from_bytes(kuz.encrypt_block(z), "big")
            acc ^= _gf128_mul_mgm(h_i, int.from_bytes(chunk, "big"))
            z = _inc_left64(z)

    _absorb(aad)
    _absorb(ct)
    len_blk = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    h_last = int.from_bytes(kuz.encrypt_block(z), "big")
    acc ^= _gf128_mul_mgm(h_last, int.from_bytes(len_blk, "big"))
    return kuz.encrypt_block(acc.to_bytes(16, "big"))


def kuznyechik_mgm_encrypt(key32: bytes, nonce16: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    if len(key32) != 32 or len(nonce16) != 16:
        raise ValueError("Kuznyechik-MGM requires 32-byte key and 16-byte nonce")
    kuz = KuznyechikCipher(key32)
    # Y_1 = E_K(0 || nonce[1..127]) (MSB cleared to 0 per RFC 9058 Section 4.2)
    n_enc = bytes([nonce16[0] & 0x7F]) + nonce16[1:]
    y = kuz.encrypt_block(n_enc)
    ct = bytearray()
    for off in range(0, len(plaintext), 16):
        ks = kuz.encrypt_block(y)
        blk = plaintext[off : off + 16]
        ct.extend(a ^ b for a, b in zip(blk, ks))
        y = _inc_right64(y)
    ct_bytes = bytes(ct)
    tag = _mgm_tag(kuz, nonce16, aad, ct_bytes)
    return ct_bytes, tag


def kuznyechik_mgm_decrypt(key32: bytes, nonce16: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(key32) != 32 or len(nonce16) != 16:
        raise ValueError("Kuznyechik-MGM requires 32-byte key and 16-byte nonce")
    kuz = KuznyechikCipher(key32)
    expected = _mgm_tag(kuz, nonce16, aad, ciphertext)
    if expected != tag:
        raise ValueError("Kuznyechik-MGM authentication tag mismatch")
    n_enc = bytes([nonce16[0] & 0x7F]) + nonce16[1:]
    y = kuz.encrypt_block(n_enc)
    pt = bytearray()
    for off in range(0, len(ciphertext), 16):
        ks = kuz.encrypt_block(y)
        blk = ciphertext[off : off + 16]
        pt.extend(a ^ b for a, b in zip(blk, ks))
        y = _inc_right64(y)
    return bytes(pt)


class KuznyechikMgmCipher:
    name = "Kuznyechik-MGM"

    def __init__(self, key: bytes, *, variant: str = "Kuznyechik-MGM-128", nonce: bytes | None = None, aad: bytes = b""):
        if len(key) != 32:
            raise ValueError("Kuznyechik-MGM requires 32-byte Kuznyechik key")
        self.key = bytes(key)
        self.variant = variant
        self.nonce = bytes(nonce) if nonce is not None else bytes(range(16))
        self.aad = bytes(aad)

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = kuznyechik_mgm_encrypt(self.key, self.nonce, pt, self.aad)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < 16:
            raise ValueError("ciphertext+tag must be at least 16 bytes")
        return kuznyechik_mgm_decrypt(self.key, self.nonce, ct_tag[:-16], ct_tag[-16:], self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
