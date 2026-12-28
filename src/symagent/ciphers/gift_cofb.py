"""GIFT-COFB AEAD and GIFT-128 block cipher (Banik et al., CHES 2017 / NIST LWC Finalist).

Implements bitsliced GIFTb-128 (40 rounds, 128-bit block, 128-bit key) and the
Combined Feedback (COFB) AEAD mode per the NIST LWC Finalist v1.1 specification.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

_GIFT_RC = (
    0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B, 0x37, 0x2F,
    0x1E, 0x3C, 0x39, 0x33, 0x27, 0x0E, 0x1D, 0x3A, 0x35, 0x2B,
    0x16, 0x2C, 0x18, 0x30, 0x21, 0x02, 0x05, 0x0B, 0x17, 0x2E,
    0x1C, 0x38, 0x31, 0x23, 0x06, 0x0D, 0x1B, 0x36, 0x2D, 0x1A,
)

MASK32 = 0xFFFFFFFF


def _rowperm(s: int, b0: int, b1: int, b2: int, b3: int) -> int:
    t = 0
    for b in range(8):
        t |= ((s >> (4 * b + 0)) & 1) << (b + 8 * b0)
        t |= ((s >> (4 * b + 1)) & 1) << (b + 8 * b1)
        t |= ((s >> (4 * b + 2)) & 1) << (b + 8 * b2)
        t |= ((s >> (4 * b + 3)) & 1) << (b + 8 * b3)
    return t


def _rotr16(x: int, n: int) -> int:
    return ((x >> n) | (x << (16 - n))) & 0xFFFF


def giftb128_encrypt(block: bytes, key: bytes) -> bytes:
    """Encrypt one 16-byte block with bitsliced GIFTb-128 (used in GIFT-COFB)."""
    s = list(struct.unpack(">4I", block))
    w = list(struct.unpack(">8H", key))

    for r in range(40):
        # SubCells (bitsliced GIFT S-box on 4 x 32-bit rows)
        s[1] ^= s[0] & s[2]
        s[0] ^= s[1] & s[3]
        s[2] ^= s[0] | s[1]
        s[3] ^= s[2]
        s[1] ^= s[3]
        s[3] ^= MASK32
        s[2] ^= s[0] & s[1]
        s[0], s[3] = s[3], s[0]

        # PermBits
        s[0] = _rowperm(s[0], 0, 3, 2, 1)
        s[1] = _rowperm(s[1], 1, 0, 3, 2)
        s[2] = _rowperm(s[2], 2, 1, 0, 3)
        s[3] = _rowperm(s[3], 3, 2, 1, 0)

        # AddRoundKey (U = w[2]||w[3], V = w[6]||w[7])
        u = (w[2] << 16) | w[3]
        v = (w[6] << 16) | w[7]
        s[2] ^= u
        s[1] ^= v
        s[3] ^= 0x80000000 ^ _GIFT_RC[r]

        # Key state update
        t6 = _rotr16(w[6], 2)
        t7 = _rotr16(w[7], 12)
        w = [t6, t7, w[0], w[1], w[2], w[3], w[4], w[5]]

    return struct.pack(">4I", *s)


def _pad128(blk: bytes) -> bytes:
    if len(blk) == 16:
        return blk
    return blk + b"\x80" + b"\x00" * (15 - len(blk))


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _g_func(y: bytes) -> bytes:
    # G(Y1 || Y2) = Y2 || (Y1 <<< 1) on 64-bit halves
    y1 = int.from_bytes(y[:8], "big")
    y2 = y[8:]
    y1_rot = ((y1 << 1) | (y1 >> 63)) & ((1 << 64) - 1)
    return y2 + y1_rot.to_bytes(8, "big")


def _double_half_block(d: bytes) -> bytes:
    # Multiplication by 2 in GF(2^64) with primitive poly x^64 + x^4 + x^3 + x + 1 (0x1B)
    v = int.from_bytes(d, "big")
    msb = (v >> 63) & 1
    v = ((v << 1) & ((1 << 64) - 1)) ^ (0x1B if msb else 0)
    return v.to_bytes(8, "big")


def _triple_half_block(d: bytes) -> bytes:
    return _xor_bytes(d, _double_half_block(d))


def _pho1(y: bytes, m: bytes) -> bytes:
    return _xor_bytes(_g_func(y), m)


class GiftCofbCipher:
    """GIFT-COFB AEAD reference implementation (NIST LWC Finalist v1.1)."""

    def __init__(
        self,
        key: bytes,
        nonce: bytes = bytes(16),
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 16:
            raise ValueError("GIFT-COFB requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "GIFT-COFB"

    def _process_ad(self, ad: bytes, pt_empty: bool) -> Tuple[bytes, bytes]:
        y = giftb128_encrypt(self.nonce, self.key)
        offset = y[:8]
        # Split AD into 16-byte blocks (at least 1 block even when empty)
        if not ad:
            blocks = [b""]
        else:
            blocks = [ad[i : i + 16] for i in range(0, len(ad), 16)]
        for idx, blk in enumerate(blocks):
            is_last = idx == len(blocks) - 1
            if not is_last:
                offset = _double_half_block(offset)
                x = _pho1(y, blk)
                x = _xor_bytes(x[:8], offset) + x[8:]
                y = giftb128_encrypt(x, self.key)
            else:
                if len(blk) == 16 and len(ad) > 0:
                    offset = _triple_half_block(offset)
                else:
                    offset = _triple_half_block(_triple_half_block(offset))
                if pt_empty:
                    offset = _triple_half_block(_triple_half_block(offset))
                x = _pho1(y, _pad128(blk))
                x = _xor_bytes(x[:8], offset) + x[8:]
                y = giftb128_encrypt(x, self.key)
        return y, offset

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        y, offset = self._process_ad(ad, pt_empty=(len(plaintext) == 0))
        ct = bytearray()
        if plaintext:
            blocks = [plaintext[i : i + 16] for i in range(0, len(plaintext), 16)]
            for idx, blk in enumerate(blocks):
                is_last = idx == len(blocks) - 1
                c_blk = _xor_bytes(y[: len(blk)], blk)
                ct.extend(c_blk)
                if not is_last:
                    offset = _double_half_block(offset)
                else:
                    if len(blk) == 16:
                        offset = _triple_half_block(offset)
                    else:
                        offset = _triple_half_block(_triple_half_block(offset))
                x = _pho1(y, _pad128(blk))
                x = _xor_bytes(x[:8], offset) + x[8:]
                y = giftb128_encrypt(x, self.key)
        return bytes(ct), y

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        y, offset = self._process_ad(ad, pt_empty=(len(ciphertext) == 0))
        pt = bytearray()
        if ciphertext:
            blocks = [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)]
            for idx, blk in enumerate(blocks):
                is_last = idx == len(blocks) - 1
                m_blk = _xor_bytes(y[: len(blk)], blk)
                pt.extend(m_blk)
                if not is_last:
                    offset = _double_half_block(offset)
                else:
                    if len(blk) == 16:
                        offset = _triple_half_block(offset)
                    else:
                        offset = _triple_half_block(_triple_half_block(offset))
                x = _pho1(y, _pad128(m_blk))
                x = _xor_bytes(x[:8], offset) + x[8:]
                y = giftb128_encrypt(x, self.key)
        if y != tag:
            raise ValueError("GIFT-COFB authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("GIFT-COFB ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
