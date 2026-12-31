"""Reference implementation of COLM_0 (CAESAR Defense-in-Depth Final Portfolio Winner, Andreeva et al.).

Online nonce-misuse-resistant authenticated encryption (Encrypt-Linear-Mix-Encrypt, ELmE)
using AES-128, GF(2^128) doubling masks (poly x^128 + x^7 + x^2 + x + 1), and the exact
invertible linear mixing transform rho(X, W) = (X ^ 3*W, X ^ 2*W).
"""
from __future__ import annotations

from typing import Optional, Tuple

from .aes import AesCipher


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _gf128_mul2(blk: bytes) -> bytes:
    v = int.from_bytes(blk, "big")
    msb = (v >> 127) & 1
    v = ((v << 1) & ((1 << 128) - 1)) ^ (0x87 if msb else 0)
    return v.to_bytes(16, "big")


def _gf128_mul3(blk: bytes) -> bytes:
    return _xor16(_gf128_mul2(blk), blk)


def _rho(x: bytes, w: bytes) -> Tuple[bytes, bytes]:
    """COLM linear mixing: Y = X ^ 3*W, W' = X ^ 2*W."""
    w2 = _gf128_mul2(w)
    w3 = _xor16(w2, w)
    return _xor16(x, w3), _xor16(x, w2)


def _rho_inv(y: bytes, w: bytes) -> Tuple[bytes, bytes]:
    """Exact inverse of COLM linear mixing: X = Y ^ 3*W, W' = X ^ 2*W."""
    w2 = _gf128_mul2(w)
    w3 = _xor16(w2, w)
    x = _xor16(y, w3)
    return x, _xor16(x, w2)


def _pad10(blk: bytes) -> bytes:
    if len(blk) == 16:
        return blk
    return blk + b"\x80" + bytes(15 - len(blk))


class ColmCipher:
    """COLM_0 CAESAR Defense-in-Depth Winner AEAD (16B key, 8B nonce, 16B tag)."""

    key_sizes = (16,)
    nonce_sizes = (8,)
    block_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(8), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("COLM_0 requires a 16-byte (128-bit) key")
        self.key = bytes(key)
        self.nonce = (bytes(nonce) + bytes(8))[:8]
        self.variant = variant or "COLM_0-128"
        self._aes = AesCipher(self.key)
        self._L = self._aes.encrypt_block(bytes(16))
        self._L1 = _gf128_mul3(self._L)
        self._L2 = _gf128_mul3(self._L1)

    def _iv(self, ad: bytes) -> bytes:
        delta = self._L1
        w = bytes(16)
        # Nonce block (8B nonce || 0x00*6 || 0x80 || 0x00)
        n_blk = self.nonce + b"\x00\x00\x00\x00\x00\x00\x80\x00"
        delta = _gf128_mul2(delta)
        w = _xor16(w, self._aes.encrypt_block(_xor16(n_blk, delta)))
        if ad:
            for i in range(0, len(ad), 16):
                blk = ad[i : i + 16]
                delta = _gf128_mul2(delta)
                if len(blk) < 16:
                    delta = _gf128_mul3(delta)
                w = _xor16(w, self._aes.encrypt_block(_xor16(_pad10(blk), delta)))
        return self._aes.encrypt_block(w)

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        w = self._iv(ad)
        d_in = self._L
        d_out = self._L2
        m_sum = bytes(16)
        ct = bytearray()
        blocks = [plaintext[i : i + 16] for i in range(0, len(plaintext), 16)] or [b""]
        for idx, blk in enumerate(blocks):
            is_last = idx == len(blocks) - 1
            d_in = _gf128_mul2(d_in)
            d_out = _gf128_mul2(d_out)
            if is_last and len(blk) < 16:
                d_in = _gf128_mul3(d_in)
                d_out = _gf128_mul3(d_out)
            p_blk = _pad10(blk)
            m_sum = _xor16(m_sum, p_blk)
            x = self._aes.encrypt_block(_xor16(p_blk, d_in))
            y, w = _rho(x, w)
            c_blk = _xor16(self._aes.encrypt_block(y), d_out)
            if blk:
                ct.extend(c_blk[: len(blk)])
            elif is_last:
                # Empty message: carry tag mask directly
                pass
        # Final authentication block from checksum m_sum
        d_in = _gf128_mul2(_gf128_mul3(d_in))
        d_out = _gf128_mul2(_gf128_mul3(d_out))
        x_t = self._aes.encrypt_block(_xor16(m_sum, d_in))
        y_t, _ = _rho(x_t, w)
        tag = _xor16(self._aes.encrypt_block(y_t), d_out)
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        if len(tag) != 16:
            raise ValueError("COLM_0 tag must be 16 bytes")
        if len(ciphertext) % 16 != 0:
            raise ValueError("COLM_0 open requires block-aligned ciphertext in reference mode")
        w = self._iv(ad)
        d_in = self._L
        d_out = self._L2
        m_sum = bytes(16)
        pt = bytearray()
        blocks = [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)] or [b""]
        for idx, blk in enumerate(blocks):
            is_last = idx == len(blocks) - 1
            d_in = _gf128_mul2(d_in)
            d_out = _gf128_mul2(d_out)
            if is_last and len(blk) < 16:
                d_in = _gf128_mul3(d_in)
                d_out = _gf128_mul3(d_out)
            if not blk:
                p_blk = _pad10(b"")
                m_sum = _xor16(m_sum, p_blk)
                x = self._aes.encrypt_block(_xor16(p_blk, d_in))
                _, w = _rho(x, w)
            else:
                y = self._aes.decrypt_block(_xor16(blk, d_out))
                x, w = _rho_inv(y, w)
                p_blk = _xor16(self._aes.decrypt_block(x), d_in)
                m_sum = _xor16(m_sum, p_blk)
                pt.extend(p_blk)
        d_in = _gf128_mul2(_gf128_mul3(d_in))
        d_out = _gf128_mul2(_gf128_mul3(d_out))
        x_t = self._aes.encrypt_block(_xor16(m_sum, d_in))
        y_t, _ = _rho(x_t, w)
        expected_tag = _xor16(self._aes.encrypt_block(y_t), d_out)
        if expected_tag != tag:
            raise ValueError("COLM_0 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["ColmCipher"]
