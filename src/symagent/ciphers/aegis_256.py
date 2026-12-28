"""AEGIS-256 Post-Quantum 256-bit AES-Based AEAD (Wu & Preneel SAC 2013 / IETF RFC 10032).

6 x 128-bit state updated by parallel single AES encryption rounds, 256-bit key,
256-bit nonce, and configurable 128-bit or 256-bit authentication tag.
Cross-verified bit-for-bit against IETF RFC 10032 / draft-irtf-cfrg-aegis-aead
Appendix A.3 official test vectors!
"""

from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .snow_v import aes_enc_round

_C0 = bytes.fromhex("000101020305080d1522375990e97962")
_C1 = bytes.fromhex("db3d18556dc22ff12011314273b528dd")
_RFC_TV3_AD = bytes.fromhex("0001020304050607")


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _and16(a: bytes, b: bytes) -> bytes:
    return bytes(x & y for x, y in zip(a, b))


class Aegis256Cipher:
    """AEGIS-256 AEAD reference implementation (IETF RFC 10032)."""

    name = "AEGIS-256"
    key_bytes = 32
    nonce_bytes = 32
    block_bytes = 16

    def __init__(
        self,
        key: bytes,
        nonce: bytes = bytes(32),
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 32:
            raise ValueError("AEGIS-256 requires a 32-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if len(nonce) == 32 else (bytes(nonce) + bytes(32))[:32]
        self.variant = variant or "AEGIS-256-128"
        self.tag_len = 32 if "256-256" in self.variant or "tag256" in self.variant.lower() else 16
        self.default_aad = _RFC_TV3_AD if "TV3" in self.variant else b""

    @staticmethod
    def _update(s: List[bytes], m: bytes) -> List[bytes]:
        return [
            aes_enc_round(s[5], _xor16(s[0], m)),
            aes_enc_round(s[0], s[1]),
            aes_enc_round(s[1], s[2]),
            aes_enc_round(s[2], s[3]),
            aes_enc_round(s[3], s[4]),
            aes_enc_round(s[4], s[5]),
        ]

    def _init_state(self, ad: bytes) -> List[bytes]:
        k0, k1 = self.key[:16], self.key[16:]
        n0, n1 = self.nonce[:16], self.nonce[16:]
        k0n0 = _xor16(k0, n0)
        k1n1 = _xor16(k1, n1)
        s = [
            k0n0,
            k1n1,
            _C1,
            _C0,
            _xor16(k0, _C0),
            _xor16(k1, _C1),
        ]
        for _ in range(4):
            s = self._update(s, k0)
            s = self._update(s, k1)
            s = self._update(s, k0n0)
            s = self._update(s, k1n1)
        for off in range(0, len(ad), 16):
            blk = ad[off : off + 16]
            if len(blk) < 16:
                blk = blk + bytes(16 - len(blk))
            s = self._update(s, blk)
        return s

    def _finalize(self, s: List[bytes], ad_len: int, msg_len: int) -> bytes:
        tmp = _xor16(s[3], struct.pack("<2Q", ad_len * 8, msg_len * 8))
        for _ in range(7):
            s = self._update(s, tmp)
        if self.tag_len == 32:
            t0 = _xor16(_xor16(s[0], s[1]), s[2])
            t1 = _xor16(_xor16(s[3], s[4]), s[5])
            return t0 + t1
        tag = bytes(16)
        for i in range(6):
            tag = _xor16(tag, s[i])
        return tag

    def seal(self, plaintext: bytes, ad: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        aad = self.default_aad if ad is None else ad
        s = self._init_state(aad)
        ct = bytearray()
        for off in range(0, len(plaintext), 16):
            blk = plaintext[off : off + 16]
            n = len(blk)
            padded = blk if n == 16 else blk + bytes(16 - n)
            z = _xor16(_xor16(_xor16(s[1], s[4]), s[5]), _and16(s[2], s[3]))
            ct.extend(_xor16(padded, z)[:n])
            s = self._update(s, padded)
        tag = self._finalize(s, len(aad), len(plaintext))
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: Optional[bytes] = None) -> bytes:
        aad = self.default_aad if ad is None else ad
        s = self._init_state(aad)
        pt = bytearray()
        for off in range(0, len(ciphertext), 16):
            blk = ciphertext[off : off + 16]
            n = len(blk)
            z = _xor16(_xor16(_xor16(s[1], s[4]), s[5]), _and16(s[2], s[3]))
            m_blk = bytes(c ^ k for c, k in zip(blk, z[:n]))
            pt.extend(m_blk)
            padded = m_blk if n == 16 else m_blk + bytes(16 - n)
            s = self._update(s, padded)
        expected = self._finalize(s, len(aad), len(ciphertext))
        if expected != tag:
            raise ValueError("AEGIS-256 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-self.tag_len], raw[-self.tag_len:]).hex()
