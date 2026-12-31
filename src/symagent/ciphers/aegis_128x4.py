"""Reference implementation of AEGIS-128X4 (4-lane AVX-512 SIMD AEGIS AEAD, IRTF RFC 10032 family).

Runs four domain-separated 8x128-bit AEGIS-128L state lanes in parallel (processing
128-byte / 1024-bit plaintext blocks per step) with 128-bit key, 128-bit nonce, and
128-bit authentication tag.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .aegis import Aegis128LCipher, _C0, _C1, _and16, _xor16
from .aegis_128x2 import _lane_ctx


class Aegis128X4Cipher:
    """AEGIS-128X4 vectorized 4-lane AEAD cipher (IRTF RFC 10032 family)."""

    key_sizes = (16,)
    nonce_sizes = (16,)
    block_bytes = 128
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("AEGIS-128X4 requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = nonce if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "AEGIS-128X4"

    def _init_lanes(self, ad: bytes) -> List[List[bytes]]:
        kn = _xor16(self.key, self.nonce)
        lanes: List[List[bytes]] = []
        for idx in range(4):
            ctx = _lane_ctx(idx, 4)
            s = [
                kn,
                _C1,
                _C0,
                _C1,
                kn,
                _xor16(self.key, _C0),
                _xor16(self.key, _C1),
                _xor16(self.key, _C0),
            ]
            for _ in range(10):
                s[3] = _xor16(s[3], ctx)
                s[7] = _xor16(s[7], ctx)
                s = Aegis128LCipher._update(s, self.nonce, self.key)
            lanes.append(s)

        for i in range(0, len(ad), 128):
            blk = ad[i : i + 128]
            if len(blk) < 128:
                blk = blk + bytes(128 - len(blk))
            for idx in range(4):
                lanes[idx] = Aegis128LCipher._update(
                    lanes[idx], blk[idx * 16 : (idx + 1) * 16], blk[64 + idx * 16 : 64 + (idx + 1) * 16]
                )
        return lanes

    @staticmethod
    def _keystream(s: List[bytes]) -> Tuple[bytes, bytes]:
        z0 = _xor16(_xor16(s[6], s[1]), _and16(s[2], s[3]))
        z1 = _xor16(_xor16(s[2], s[5]), _and16(s[6], s[7]))
        return z0, z1

    def _finalize(self, lanes: List[List[bytes]], ad_len: int, msg_len: int) -> bytes:
        lens = struct.pack("<2Q", ad_len * 8, msg_len * 8)
        for idx in range(4):
            t = _xor16(lanes[idx][2], lens)
            for _ in range(7):
                lanes[idx] = Aegis128LCipher._update(lanes[idx], t, t)
        tag = bytes(16)
        for idx in range(4):
            for i in range(7):
                tag = _xor16(tag, lanes[idx][i])
        return tag

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        lanes = self._init_lanes(ad)
        ct = bytearray()
        for i in range(0, len(plaintext), 128):
            blk = plaintext[i : i + 128]
            n = len(blk)
            padded = blk if n == 128 else blk + bytes(128 - n)
            first_half = bytearray()
            second_half = bytearray()
            for idx in range(4):
                m0 = padded[idx * 16 : (idx + 1) * 16]
                m1 = padded[64 + idx * 16 : 64 + (idx + 1) * 16]
                z0, z1 = self._keystream(lanes[idx])
                first_half.extend(_xor16(m0, z0))
                second_half.extend(_xor16(m1, z1))
                lanes[idx] = Aegis128LCipher._update(lanes[idx], m0, m1)
            ct.extend((bytes(first_half) + bytes(second_half))[:n])
        tag = self._finalize(lanes, len(ad), len(plaintext))
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        lanes = self._init_lanes(ad)
        pt = bytearray()
        for i in range(0, len(ciphertext), 128):
            blk = ciphertext[i : i + 128]
            n = len(blk)
            ks_lo = bytearray()
            ks_hi = bytearray()
            for idx in range(4):
                z0, z1 = self._keystream(lanes[idx])
                ks_lo.extend(z0)
                ks_hi.extend(z1)
            ks = bytes(ks_lo) + bytes(ks_hi)
            m_blk = bytes(c ^ k for c, k in zip(blk, ks[:n]))
            pt.extend(m_blk)
            padded = m_blk if n == 128 else m_blk + bytes(128 - n)
            for idx in range(4):
                lanes[idx] = Aegis128LCipher._update(
                    lanes[idx], padded[idx * 16 : (idx + 1) * 16], padded[64 + idx * 16 : 64 + (idx + 1) * 16]
                )
        expected = self._finalize(lanes, len(ad), len(ciphertext))
        if expected != tag:
            raise ValueError("AEGIS-128X4 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("AEGIS-128X4 ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["Aegis128X4Cipher"]
