"""AES-GCM-SIV (IETF RFC 8452) Nonce Misuse-Resistant AEAD cipher.

Implements AES-128-GCM-SIV and AES-256-GCM-SIV using POLYVAL over GF(2^128)
and AES-CTR with per-nonce key derivation.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MASK128 = (1 << 128) - 1
# GHASH polynomial for reflected GF(2^128) multiplication
R_POLY = 0xE1000000000000000000000000000000


def _aes_ecb(key: bytes, block: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def _bitrev128(x: int) -> int:
    # Reverse all 128 bits
    out = 0
    for i in range(128):
        if (x >> i) & 1:
            out |= 1 << (127 - i)
    return out


def _ghash_mul(x: int, y: int) -> int:
    z = 0
    v = x & MASK128
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= R_POLY
    return z & MASK128


def polyval_mul(x_le: bytes, h_le: bytes) -> bytes:
    """RFC 8452 Section 3: POLYVAL multiplication mulX_POLYVAL(X, H) = byteReverse(mulX_GHASH(rev(X), rev(H)))."""
    # Standard relation from RFC 8452 Appendix A:
    # POLYVAL(H, X) = byteReverse(GHASH(mulX_GHASH(byteReverse(H)), byteReverse(X)))
    x_be = int.from_bytes(x_le[::-1], "big")
    h_be = int.from_bytes(h_le[::-1], "big")
    # mulX_GHASH(h_be): multiply by x in GHASH field
    lsb = h_be & 1
    hx = (h_be >> 1) ^ (R_POLY if lsb else 0)
    prod = _ghash_mul(x_be, hx)
    return prod.to_bytes(16, "big")[::-1]


def polyval(h_le: bytes, data: bytes) -> bytes:
    """Compute 16-byte POLYVAL over 16-byte blocks."""
    s = bytes(16)
    for i in range(0, len(data), 16):
        blk = data[i : i + 16]
        xored = bytes(a ^ b for a, b in zip(s, blk))
        s = polyval_mul(xored, h_le)
    return s


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return data if rem == 0 else data + bytes(16 - rem)


class AesGcmSivCipher:
    """IETF RFC 8452 AES-128/256-GCM-SIV Nonce Misuse-Resistant AEAD."""

    block_bytes = 16

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) not in (16, 32):
            raise ValueError("AES-GCM-SIV key must be 16 or 32 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.nonce = nonce if nonce else bytes(12)
        if len(self.nonce) != 12:
            raise ValueError("AES-GCM-SIV nonce must be 12 bytes")
        self.variant = variant or f"AES-{len(key) * 8}-GCM-SIV"
        self.counter = counter

    def _derive_keys(self) -> Tuple[bytes, bytes]:
        blocks = [_aes_ecb(self.key, struct.pack("<I", i) + self.nonce)[:8] for i in range(4 if self.key_bytes == 16 else 6)]
        msg_auth_key = blocks[0] + blocks[1]
        msg_enc_key = b"".join(blocks[2:])
        return msg_auth_key, msg_enc_key

    def _ctr_crypt(self, enc_key: bytes, tag: bytes, data: bytes) -> bytes:
        ctr_block = bytearray(tag)
        ctr_block[15] |= 0x80
        ctr = struct.unpack_from("<I", ctr_block, 0)[0]
        tail = bytes(ctr_block[4:])
        out = bytearray()
        for i in range(0, len(data), 16):
            ks = _aes_ecb(enc_key, struct.pack("<I", ctr) + tail)
            chunk = data[i : i + 16]
            out.extend(a ^ b for a, b in zip(chunk, ks))
            ctr = (ctr + 1) & 0xFFFFFFFF
        return bytes(out)

    def _compute_tag(self, auth_key: bytes, enc_key: bytes, plaintext: bytes, aad: bytes) -> bytes:
        len_block = struct.pack("<QQ", len(aad) * 8, len(plaintext) * 8)
        s = polyval(auth_key, _pad16(aad) + _pad16(plaintext) + len_block)
        xored = bytearray(s)
        for i in range(12):
            xored[i] ^= self.nonce[i]
        xored[15] &= 0x7F
        return _aes_ecb(enc_key, bytes(xored))

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        auth_key, enc_key = self._derive_keys()
        tag = self._compute_tag(auth_key, enc_key, plaintext, aad)
        ct = self._ctr_crypt(enc_key, tag, plaintext)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        auth_key, enc_key = self._derive_keys()
        pt = self._ctr_crypt(enc_key, tag, ciphertext)
        expected = self._compute_tag(auth_key, enc_key, pt, aad)
        if expected != tag:
            raise ValueError("AES-GCM-SIV authentication tag mismatch")
        return pt

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        ct, tag = self.seal(data, aad)
        return ct + tag

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 16:
            raise ValueError("ciphertext too short")
        return self.open(data[:-16], data[-16:], aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
