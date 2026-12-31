"""Reference implementation of Romulus-M (NIST LWC Finalist v1.3 Nonce-Misuse-Resistant AEAD).

Follows Guo, Khairallah, Minematsu & Peyrin (ToSC 2020 / NIST LWC Finalist):
Two-pass SIV-style tweakable AEAD built on Skinny-128-384+ (40 rounds):
  - Pass 1 (MAC): processes (AD, M, N) with domain separation (0x28..0x36) -> 128-bit synthetic Tag T;
  - Pass 2 (ENC): encrypts M in TBC-CTR mode using Tag T as initial state and Nonce N in TK2.
Provides full 128-bit nonce-misuse resistance (MRAE).
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from .romulus import _g_matrix, _lfsr56_step, _pad16, _xor, skinny128_384_plus_encrypt


class RomulusMCipher:
    """Romulus-M NIST LWC Finalist MRAE (16B key, 16B nonce, 16B tag)."""

    key_bytes = 16
    nonce_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Romulus-M requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = nonce if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "Romulus-M"

    @staticmethod
    def _tk1(cnt: List[int], domain: int) -> bytes:
        return bytes(cnt) + bytes([domain]) + bytes(8)

    def _compute_tag(self, ad: bytes, msg: bytes) -> bytes:
        """Pass 1: absorb AD and message blocks into Skinny-128-384+ MAC state -> 128-bit synthetic tag."""
        s = bytes(16)
        cnt = [1, 0, 0, 0, 0, 0, 0]

        ad_blocks = [ad[i : i + 16] for i in range(0, len(ad), 16)] if ad else [b""]
        msg_blocks = [msg[i : i + 16] for i in range(0, len(msg), 16)] if msg else [b""]

        # Build unified (X_1, ..., X_a, M_1, ..., M_m) sequence with exact domain bits (a_full, m_full, parity)
        w = 0x30
        if len(ad) > 0 and len(ad) % 16 == 0:
            w ^= 0x00
        else:
            w ^= 0x02
        if len(msg) > 0 and len(msg) % 16 == 0:
            w ^= 0x00
        else:
            w ^= 0x01
        if len(ad_blocks) % 2 == 0:
            w ^= 0x08
        if len(msg_blocks) % 2 == 0:
            w ^= 0x04

        # Absorb AD pairs (domain 0x28)
        idx = 0
        while idx + 1 < len(ad_blocks):
            s = _xor(s, _pad16(ad_blocks[idx]))
            _lfsr56_step(cnt)
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x28), _pad16(ad_blocks[idx + 1]), self.key)
            _lfsr56_step(cnt)
            idx += 2
        if idx < len(ad_blocks):
            s = _xor(s, _pad16(ad_blocks[idx]))
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x28), _pad16(msg_blocks[0]), self.key)
            _lfsr56_step(cnt)
            m_start = 1
        else:
            m_start = 0

        # Absorb remaining message pairs (domain 0x2C)
        m_idx = m_start
        while m_idx + 1 < len(msg_blocks):
            s = _xor(s, _pad16(msg_blocks[m_idx]))
            _lfsr56_step(cnt)
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x2C), _pad16(msg_blocks[m_idx + 1]), self.key)
            _lfsr56_step(cnt)
            m_idx += 2
        if m_idx < len(msg_blocks):
            s = _xor(s, _pad16(msg_blocks[m_idx]))

        # Finalize with Nonce N in TK2 and domain byte w
        s = skinny128_384_plus_encrypt(s, self._tk1(cnt, w), self.nonce, self.key)
        return _g_matrix(s)

    def _ctr_pass(self, tag: bytes, data: bytes) -> bytes:
        """Pass 2: TBC-CTR encryption/decryption seeded with synthetic tag T."""
        if not data:
            return b""
        s = tag
        cnt = [1, 0, 0, 0, 0, 0, 0]
        out = bytearray()
        for i in range(0, len(data), 16):
            blk = data[i : i + 16]
            s = skinny128_384_plus_encrypt(s, self._tk1(cnt, 0x24), self.nonce, self.key)
            ks = _g_matrix(s)
            out.extend(_xor(blk, ks[: len(blk)]))
            _lfsr56_step(cnt)
        return bytes(out)

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        tag = self._compute_tag(ad, plaintext)
        ct = self._ctr_pass(tag, plaintext)
        return ct, tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        if len(tag) != 16:
            raise ValueError("Romulus-M tag must be 16 bytes")
        pt = self._ctr_pass(tag, ciphertext)
        expected = self._compute_tag(ad, pt)
        if expected != tag:
            raise ValueError("Romulus-M authentication tag mismatch")
        return pt

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Romulus-M ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["RomulusMCipher"]
