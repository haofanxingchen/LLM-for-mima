"""Romulus-N AEAD & Skinny-128-384+ reference implementation (NIST LWC Finalist).

Follows Guo, Khairallah, Minematsu & Peyrin (ToSC 2020 / NIST LWC Finalist v1.3):
- Underlying tweakable block cipher: Skinny-128-384+ (40 rounds, 128-bit block,
  384-bit tweakey TK1 || TK2 || TK3, 8-bit SKINNY S-box, ShiftRows, MixColumns)
- Romulus-N mode: 128-bit key, 128-bit nonce, 128-bit tag, 56-bit LFSR counter,
  domain separation byte B, and linear feedback matrix G.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from .skinny import SBOX8


def _lfsr2_8(x: int) -> int:
    return ((x << 1) & 0xFE) | (((x >> 7) ^ (x >> 5)) & 1)


def _lfsr3_8(x: int) -> int:
    return ((x >> 1) & 0x7F) | (((x & 1) ^ ((x >> 6) & 1)) << 7)

_PT_TWEAKEY = (9, 15, 8, 13, 10, 14, 12, 11, 0, 1, 2, 3, 4, 5, 6, 7)


def _skinny_round_constants(rounds: int = 40) -> List[int]:
    rc = 0
    out = []
    for _ in range(rounds):
        rc = ((rc << 1) & 0x3F) | ((((rc >> 5) ^ (rc >> 4)) ^ 1) & 1)
        out.append(rc)
    return out


_RC40 = _skinny_round_constants(40)


def skinny128_384_plus_encrypt(block: bytes, tk1: bytes, tk2: bytes, tk3: bytes) -> bytes:
    """Encrypt one 16-byte block with Skinny-128-384+ (40 rounds, used in Romulus-N)."""
    s = list(block)
    t1 = list(tk1)
    t2 = list(tk2)
    t3 = list(tk3)
    for r in range(40):
        # SubCells
        s = [SBOX8[x] for x in s]
        # AddConstants
        rc = _RC40[r]
        s[0] ^= rc & 0x0F
        s[4] ^= (rc >> 4) & 0x03
        s[8] ^= 0x02
        # AddRoundTweakey (top 2 rows = first 8 bytes)
        for i in range(8):
            s[i] ^= t1[i] ^ t2[i] ^ t3[i]
        # Tweakey update
        t1 = [t1[_PT_TWEAKEY[i]] for i in range(16)]
        t2 = [t2[_PT_TWEAKEY[i]] for i in range(16)]
        t3 = [t3[_PT_TWEAKEY[i]] for i in range(16)]
        for i in range(8):
            t2[i] = _lfsr2_8(t2[i])
            t3[i] = _lfsr3_8(t3[i])
        # ShiftRows (row-major 4x4: row r shifted right by r)
        s = [
            s[0], s[1], s[2], s[3],
            s[7], s[4], s[5], s[6],
            s[10], s[11], s[8], s[9],
            s[13], s[14], s[15], s[12],
        ]
        # MixColumns
        for c in range(4):
            s0, s1, s2, s3 = s[c], s[4 + c], s[8 + c], s[12 + c]
            s[4 + c] = s0
            s[8 + c] = s1 ^ s2
            s[12 + c] = s0 ^ s2
            s[c] = s0 ^ s2 ^ s3
    return bytes(s)


def _g_matrix(s: bytes) -> bytes:
    """Romulus linear feedback matrix G applied per byte: ((b>>1) ^ ((b^b<<7)&0x80))."""
    return bytes(((b >> 1) ^ (((b & 1) ^ ((b >> 7) & 1)) << 7)) & 0xFF for b in s)


def _lfsr56_step(cnt: List[int]) -> None:
    """56-bit GF(2^56) LFSR counter update (x^56 + x^7 + x^4 + x^2 + 1) in little-endian 7 bytes."""
    fb = (cnt[6] >> 7) & 1
    for i in range(6, 0, -1):
        cnt[i] = ((cnt[i] << 1) | (cnt[i - 1] >> 7)) & 0xFF
    cnt[0] = (cnt[0] << 1) & 0xFF
    if fb:
        cnt[0] ^= 0x95


def _pad16(blk: bytes) -> bytes:
    if len(blk) == 16:
        return blk
    return blk + bytes(15 - len(blk)) + bytes([len(blk)])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class RomulusNCipher:
    """Romulus-N NIST LWC Finalist AEAD (Skinny-128-384+, 16B key, 16B nonce, 16B tag)."""

    key_bytes = 16
    nonce_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Romulus-N requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + bytes(16))[:16]
        self.variant = variant or "Romulus-N"

    def _tk1(self, cnt: List[int], domain: int) -> bytes:
        return bytes(cnt) + bytes([domain]) + bytes(8)

    def _rho(self, s: bytes, m: bytes, decrypt: bool = False) -> Tuple[bytes, bytes]:
        gs = _g_matrix(s)
        if not decrypt:
            c = _xor(m, gs[: len(m)])
            sp = _xor(s, _pad16(m))
            return sp, c
        m_out = _xor(m, gs[: len(m)])
        sp = _xor(s, _pad16(m_out))
        return sp, m_out

    def _process_ad(self, ad: bytes) -> Tuple[bytes, List[int]]:
        s = bytes(16)
        cnt = [1, 0, 0, 0, 0, 0, 0]
        if not ad:
            # Single empty AD block
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x1A), self.nonce, self.key)
            return s, [1, 0, 0, 0, 0, 0, 0]
        blocks = [ad[i : i + 16] for i in range(0, len(ad), 16)]
        # Process pairs of AD blocks (odd block into state, even block into TK2)
        idx = 0
        while idx + 1 < len(blocks):
            s = _xor(s, _pad16(blocks[idx]))
            _lfsr56_step(cnt)
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x08), _pad16(blocks[idx + 1]), self.key)
            _lfsr56_step(cnt)
            idx += 2
        if idx < len(blocks):
            last = blocks[idx]
            s = _xor(s, _pad16(last))
            dom = 0x18 if len(last) == 16 else 0x1A
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, dom), self.nonce, self.key)
        else:
            dom = 0x18 if len(blocks[-1]) == 16 else 0x1A
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, dom), self.nonce, self.key)
        return s, [1, 0, 0, 0, 0, 0, 0]

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        s, cnt = self._process_ad(ad)
        ct = bytearray()
        if not plaintext:
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x15), self.nonce, self.key)
            return b"", _g_matrix(s)
        blocks = [plaintext[i : i + 16] for i in range(0, len(plaintext), 16)]
        for idx, blk in enumerate(blocks):
            is_last = idx == len(blocks) - 1
            s, cblk = self._rho(s, blk, decrypt=False)
            ct.extend(cblk)
            if not is_last:
                s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x04), self.nonce, self.key)
                _lfsr56_step(cnt)
            else:
                dom = 0x14 if len(blk) == 16 else 0x15
                s = skinny128_384_plus_encrypt(s, self._tk1(cnt, dom), self.nonce, self.key)
        return bytes(ct), _g_matrix(s)

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        s, cnt = self._process_ad(ad)
        pt = bytearray()
        if not ciphertext:
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x15), self.nonce, self.key)
            if _g_matrix(s) != tag:
                raise ValueError("Romulus-N authentication tag mismatch")
            return b""
        blocks = [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)]
        for idx, blk in enumerate(blocks):
            is_last = idx == len(blocks) - 1
            s, mblk = self._rho(s, blk, decrypt=True)
            pt.extend(mblk)
            if not is_last:
                s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x04), self.nonce, self.key)
                _lfsr56_step(cnt)
            else:
                dom = 0x14 if len(blk) == 16 else 0x15
                s = skinny128_384_plus_encrypt(s, self._tk1(cnt, dom), self.nonce, self.key)
        if _g_matrix(s) != tag:
            raise ValueError("Romulus-N authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Romulus-N ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()
