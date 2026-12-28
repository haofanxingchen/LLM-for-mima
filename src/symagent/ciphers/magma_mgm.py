"""Magma-MGM (IETF RFC 9058 / GOST R 34.13-2018 64-Bit Multilinear Galois Mode).

Official 64-bit block instantiation of RFC 9058 Multilinear Galois Mode (MGM)
over GOST R 34.12-2015 Magma (256-bit key, 32 Feistel rounds):
  - Non-reflected GF(2^64) multiplication mod x^64 + x^4 + x^3 + x + 1 (0x1B)
  - Right 32-bit half increment for encryption counter Y_i (Y_1 = E_K(0 || ICN))
  - Left 32-bit half increment for fresh per-block auth subkeys H_i = E_K(Z_i) (Z_1 = E_K(1 || ICN))
  - 64-bit authentication tag T = E_K(sum H_i * X_i).
"""

from __future__ import annotations

import struct
from typing import Tuple

from .magma import MagmaCipher


def _gf64_mul_mgm(a: int, b: int) -> int:
    """RFC 9058 Section 3.1 non-reflected GF(2^64) multiplication mod x^64+x^4+x^3+x+1."""
    res = 0
    v = a & 0xFFFFFFFFFFFFFFFF
    for i in range(64):
        if (b >> i) & 1:
            res ^= v
        carry = (v >> 63) & 1
        v = ((v << 1) & 0xFFFFFFFFFFFFFFFF) ^ (0x1B if carry else 0)
    return res


def _inc_right32(blk8: bytes) -> bytes:
    hi, lo = struct.unpack(">II", blk8)
    return struct.pack(">II", hi, (lo + 1) & 0xFFFFFFFF)


def _inc_left32(blk8: bytes) -> bytes:
    hi, lo = struct.unpack(">II", blk8)
    return struct.pack(">II", (hi + 1) & 0xFFFFFFFF, lo)


def _mgm64_tag(magma: MagmaCipher, nonce8: bytes, aad: bytes, ct: bytes) -> bytes:
    n_auth = bytes([nonce8[0] | 0x80]) + nonce8[1:]
    z = magma.encrypt_block(n_auth)
    acc = 0

    def _absorb(buf: bytes) -> None:
        nonlocal z, acc
        for off in range(0, len(buf), 8):
            chunk = buf[off : off + 8]
            if len(chunk) < 8:
                chunk = chunk + bytes(8 - len(chunk))
            h_i = int.from_bytes(magma.encrypt_block(z), "big")
            acc ^= _gf64_mul_mgm(h_i, int.from_bytes(chunk, "big"))
            z = _inc_left32(z)

    _absorb(aad)
    _absorb(ct)
    len_blk = struct.pack(">II", len(aad) * 8, len(ct) * 8)
    h_last = int.from_bytes(magma.encrypt_block(z), "big")
    acc ^= _gf64_mul_mgm(h_last, int.from_bytes(len_blk, "big"))
    return magma.encrypt_block(acc.to_bytes(8, "big"))


def magma_mgm_encrypt(key32: bytes, nonce8: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    if len(key32) != 32 or len(nonce8) != 8:
        raise ValueError("Magma-MGM requires 32-byte key and 8-byte nonce")
    magma = MagmaCipher(key32)
    n_enc = bytes([nonce8[0] & 0x7F]) + nonce8[1:]
    y = magma.encrypt_block(n_enc)
    ct = bytearray()
    for off in range(0, len(plaintext), 8):
        ks = magma.encrypt_block(y)
        blk = plaintext[off : off + 8]
        ct.extend(a ^ b for a, b in zip(blk, ks))
        y = _inc_right32(y)
    ct_bytes = bytes(ct)
    tag = _mgm64_tag(magma, nonce8, aad, ct_bytes)
    return ct_bytes, tag


def magma_mgm_decrypt(key32: bytes, nonce8: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(key32) != 32 or len(nonce8) != 8:
        raise ValueError("Magma-MGM requires 32-byte key and 8-byte nonce")
    magma = MagmaCipher(key32)
    expected = _mgm64_tag(magma, nonce8, aad, ciphertext)
    if expected != tag:
        raise ValueError("Magma-MGM authentication tag mismatch")
    n_enc = bytes([nonce8[0] & 0x7F]) + nonce8[1:]
    y = magma.encrypt_block(n_enc)
    pt = bytearray()
    for off in range(0, len(ciphertext), 8):
        ks = magma.encrypt_block(y)
        blk = ciphertext[off : off + 8]
        pt.extend(a ^ b for a, b in zip(blk, ks))
        y = _inc_right32(y)
    return bytes(pt)


class MagmaMgmCipher:
    name = "Magma-MGM"

    def __init__(self, key: bytes, *, variant: str = "Magma-MGM-64", nonce: bytes | None = None, aad: bytes = b""):
        if len(key) != 32:
            raise ValueError("Magma-MGM requires 32-byte Magma key")
        self.key = bytes(key)
        self.variant = variant
        self.nonce = bytes(nonce) if nonce is not None else bytes(range(8))
        self.aad = bytes(aad)

    def encrypt_block(self, pt: bytes) -> bytes:
        ct, tag = magma_mgm_encrypt(self.key, self.nonce, pt, self.aad)
        return ct + tag

    def decrypt_block(self, ct_tag: bytes) -> bytes:
        if len(ct_tag) < 8:
            raise ValueError("ciphertext+tag must be at least 8 bytes")
        return magma_mgm_decrypt(self.key, self.nonce, ct_tag[:-8], ct_tag[-8:], self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
