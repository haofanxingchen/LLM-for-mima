"""Reference implementation of AEGIS-128X2 (2-lane SIMD-vectorized AEGIS AEAD, IRTF RFC 10032 family).

Runs two domain-separated 8x128-bit AEGIS-128L state lanes in parallel (processing
64-byte / 512-bit plaintext blocks per step) with 128-bit key, 128-bit nonce, and
128-bit authentication tag.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .aegis import Aegis128LCipher, _C0, _C1, _and16, _xor16


def _lane_ctx(lane_idx: int, degree: int = 2) -> bytes:
    """Domain-separation context block for lane i in AEGIS-128X{degree}."""
    return bytes([lane_idx, degree - 1]) + bytes(14)


class Aegis128X2Cipher:
    """AEGIS-128X2 vectorized 2-lane AEAD cipher."""

    key_sizes = (16,)
    nonce_sizes = (16,)
    block_bytes = 64
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("AEGIS-128X2 requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = nonce if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "AEGIS-128X2"

    def _init_lanes(self, ad: bytes) -> Tuple[List[bytes], List[bytes]]:
        kn = _xor16(self.key, self.nonce)
        lanes: List[List[bytes]] = []
        for idx in (0, 1):
            ctx = _lane_ctx(idx, 2)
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

        for i in range(0, len(ad), 64):
            blk = ad[i : i + 64]
            if len(blk) < 64:
                blk = blk + bytes(64 - len(blk))
            lanes[0] = Aegis128LCipher._update(lanes[0], blk[0:16], blk[32:48])
            lanes[1] = Aegis128LCipher._update(lanes[1], blk[16:32], blk[48:64])
        return lanes[0], lanes[1]

    @staticmethod
    def _keystream(s: List[bytes]) -> Tuple[bytes, bytes]:
        z0 = _xor16(_xor16(s[6], s[1]), _and16(s[2], s[3]))
        z1 = _xor16(_xor16(s[2], s[5]), _and16(s[6], s[7]))
        return z0, z1

    def _finalize(self, s0: List[bytes], s1: List[bytes], ad_len: int, msg_len: int) -> bytes:
        lens = struct.pack("<2Q", ad_len * 8, msg_len * 8)
        t0 = _xor16(s0[2], lens)
        t1 = _xor16(s1[2], lens)
        for _ in range(7):
            s0 = Aegis128LCipher._update(s0, t0, t0)
            s1 = Aegis128LCipher._update(s1, t1, t1)
        tag = bytes(16)
        for i in range(7):
            tag = _xor16(tag, _xor16(s0[i], s1[i]))
        return tag

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        s0, s1 = self._init_lanes(ad)
        ct = bytearray()
        for i in range(0, len(plaintext), 64):
            blk = plaintext[i : i + 64]
            n = len(blk)
            padded = blk if n == 64 else blk + bytes(64 - n)
            m00, m10, m01, m11 = padded[0:16], padded[16:32], padded[32:48], padded[48:64]
            z00, z01 = self._keystream(s0)
            z10, z11 = self._keystream(s1)
            c_full = _xor16(m00, z00) + _xor16(m10, z10) + _xor16(m01, z01) + _xor16(m11, z11)
            ct.extend(c_full[:n])
            s0 = Aegis128LCipher._update(s0, m00, m01)
            s1 = Aegis128LCipher._update(s1, m10, m11)
        tag = self._finalize(s0, s1, len(ad), len(plaintext))
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        s0, s1 = self._init_lanes(ad)
        pt = bytearray()
        for i in range(0, len(ciphertext), 64):
            blk = ciphertext[i : i + 64]
            n = len(blk)
            z00, z01 = self._keystream(s0)
            z10, z11 = self._keystream(s1)
            ks = z00 + z10 + z01 + z11
            m_blk = bytes(c ^ k for c, k in zip(blk, ks[:n]))
            pt.extend(m_blk)
            padded = m_blk if n == 64 else m_blk + bytes(64 - n)
            s0 = Aegis128LCipher._update(s0, padded[0:16], padded[32:48])
            s1 = Aegis128LCipher._update(s1, padded[16:32], padded[48:64])
        expected = self._finalize(s0, s1, len(ad), len(ciphertext))
        if expected != tag:
            raise ValueError("AEGIS-128X2 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("AEGIS-128X2 ciphertext+tag must be at least 16 bytes")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["Aegis128X2Cipher"]
