"""AEGIS-128L high-performance AES-based AEAD (Wu & Preneel SAC 2013 / CAESAR Winner / IETF CFRG).

8 x 128-bit state updated with parallel single AES encryption rounds, 128-bit key,
128-bit nonce, and 128-bit authentication tag.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .snow_v import aes_enc_round

_C0 = bytes.fromhex("000101020305080d1522375990e97962")
_C1 = bytes.fromhex("db3d18556dc22ff12011314273b528dd")


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _and16(a: bytes, b: bytes) -> bytes:
    return bytes(x & y for x, y in zip(a, b))


class Aegis128LCipher:
    """AEGIS-128L AEAD reference implementation compatible with SymAgent KAT verifier."""

    def __init__(
        self,
        key: bytes,
        nonce: bytes = bytes(16),
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 16:
            raise ValueError("AEGIS-128L requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "AEGIS-128L"

    @staticmethod
    def _update(s: List[bytes], m0: bytes, m1: bytes) -> List[bytes]:
        return [
            aes_enc_round(s[7], _xor16(s[0], m0)),
            aes_enc_round(s[0], s[1]),
            aes_enc_round(s[1], s[2]),
            aes_enc_round(s[2], s[3]),
            aes_enc_round(s[3], _xor16(s[4], m1)),
            aes_enc_round(s[4], s[5]),
            aes_enc_round(s[5], s[6]),
            aes_enc_round(s[6], s[7]),
        ]

    def _init_state(self, ad: bytes) -> List[bytes]:
        kn = _xor16(self.key, self.nonce)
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
            s = self._update(s, self.nonce, self.key)
        # Absorb AD in 32-byte blocks
        for i in range(0, len(ad), 32):
            blk = ad[i : i + 32]
            if len(blk) < 32:
                blk = blk + bytes(32 - len(blk))
            s = self._update(s, blk[:16], blk[16:])
        return s

    def _finalize(self, s: List[bytes], ad_len: int, msg_len: int) -> bytes:
        tmp = _xor16(s[2], struct.pack("<2Q", ad_len * 8, msg_len * 8))
        for _ in range(7):
            s = self._update(s, tmp, tmp)
        tag = bytes(16)
        for i in range(7):
            tag = _xor16(tag, s[i])
        return tag

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        s = self._init_state(ad)
        ct = bytearray()
        for i in range(0, len(plaintext), 32):
            blk = plaintext[i : i + 32]
            n = len(blk)
            padded = blk if n == 32 else blk + bytes(32 - n)
            m0, m1 = padded[:16], padded[16:]
            z0 = _xor16(_xor16(s[6], s[1]), _and16(s[2], s[3]))
            z1 = _xor16(_xor16(s[2], s[5]), _and16(s[6], s[7]))
            c_blk = _xor16(m0, z0) + _xor16(m1, z1)
            ct.extend(c_blk[:n])
            s = self._update(s, m0, m1)
        tag = self._finalize(s, len(ad), len(plaintext))
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        s = self._init_state(ad)
        pt = bytearray()
        for i in range(0, len(ciphertext), 32):
            blk = ciphertext[i : i + 32]
            n = len(blk)
            z0 = _xor16(_xor16(s[6], s[1]), _and16(s[2], s[3]))
            z1 = _xor16(_xor16(s[2], s[5]), _and16(s[6], s[7]))
            ks = z0 + z1
            m_blk = bytes(c ^ k for c, k in zip(blk, ks[:n]))
            pt.extend(m_blk)
            padded = m_blk if n == 32 else m_blk + bytes(32 - n)
            s = self._update(s, padded[:16], padded[16:])
        expected = self._finalize(s, len(ad), len(ciphertext))
        if expected != tag:
            raise ValueError("AEGIS-128L authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("AEGIS-128L ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
