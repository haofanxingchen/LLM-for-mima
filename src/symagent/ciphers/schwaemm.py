"""Reference implementation of Schwaemm256-128 (NIST LWC Finalist Sparkle AEAD, Beierle et al., ToSC 2020).

Beetle-mode sponge AEAD instantiated with Sparkle384 (7 slim steps / 11 big steps):
- 256-bit rate (32 bytes), 128-bit capacity (16 bytes), 384-bit total state;
- 128-bit key, 256-bit nonce, 128-bit authentication tag.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Tuple

from .sparkle import sparkle_perm


def _pad_block(blk: bytes, rate: int = 32) -> bytes:
    if len(blk) == rate:
        return blk
    return blk + b"\x80" + bytes(rate - len(blk) - 1)


def _feistel_swap(rate_words: List[int]) -> List[int]:
    """Rate Feistel swap F(Y_L, Y_R) = (Y_R, Y_R ^ Y_L) on 8 x 32-bit rate words."""
    yl, yr = rate_words[:4], rate_words[4:]
    return yr + [yr[i] ^ yl[i] for i in range(4)]


def _rate_whitening(state: List[int]) -> List[int]:
    """W_{256,128}: XOR capacity (4 words) twice into the 8-word rate."""
    s = list(state)
    cap = s[8:12]
    for i in range(4):
        s[i] ^= cap[i]
        s[4 + i] ^= cap[i]
    return s


class SchwaemmCipher:
    """Schwaemm256-128 NIST LWC Finalist AEAD (Sparkle384_7 / Sparkle384_11)."""

    key_sizes = (16,)
    nonce_sizes = (32,)
    block_bytes = 32
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(32), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Schwaemm256-128 requires a 16-byte key")
        self.key = bytes(key)
        self.nonce = nonce if len(nonce) == 32 else (bytes(nonce) + bytes(32))[:32]
        self.variant = variant or "Schwaemm256-128"

    def _init_state(self, ad: bytes) -> List[int]:
        state = list(struct.unpack("<8I", self.nonce)) + list(struct.unpack("<4I", self.key))
        state = sparkle_perm(state, 11)
        if ad:
            n = len(ad)
            full = (n - 1) // 32
            for i in range(full + 1):
                blk = ad[i * 32 : (i + 1) * 32]
                is_last = (i == full)
                if is_last:
                    const = (4 << 24) if len(blk) < 32 else (5 << 24)
                    state[11] ^= const
                    steps = 11
                else:
                    steps = 7
                d = list(struct.unpack("<8I", _pad_block(blk, 32)))
                rw = _feistel_swap(state[:8])
                state = [rw[j] ^ d[j] for j in range(8)] + state[8:]
                state = _rate_whitening(state)
                state = sparkle_perm(state, steps)
        return state

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        state = self._init_state(ad)
        ct = bytearray()
        if plaintext:
            n = len(plaintext)
            full = (n - 1) // 32
            for i in range(full + 1):
                blk = plaintext[i * 32 : (i + 1) * 32]
                is_last = (i == full)
                if is_last:
                    const = (6 << 24) if len(blk) < 32 else (7 << 24)
                    state[11] ^= const
                    steps = 11
                else:
                    steps = 7
                d = list(struct.unpack("<8I", _pad_block(blk, 32)))
                c_words = [state[j] ^ d[j] for j in range(8)]
                ct.extend(struct.pack("<8I", *c_words)[: len(blk)])
                rw = _feistel_swap(state[:8])
                state = [rw[j] ^ d[j] for j in range(8)] + state[8:]
                state = _rate_whitening(state)
                state = sparkle_perm(state, steps)
        k_words = struct.unpack("<4I", self.key)
        tag = struct.pack("<4I", *(state[8 + j] ^ k_words[j] for j in range(4)))
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        state = self._init_state(ad)
        pt = bytearray()
        if ciphertext:
            n = len(ciphertext)
            full = (n - 1) // 32
            for i in range(full + 1):
                blk = ciphertext[i * 32 : (i + 1) * 32]
                is_last = (i == full)
                if is_last:
                    const = (6 << 24) if len(blk) < 32 else (7 << 24)
                    state[11] ^= const
                    steps = 11
                else:
                    steps = 7
                s_bytes = struct.pack("<8I", *state[:8])
                m_blk = bytes(c ^ s for c, s in zip(blk, s_bytes[: len(blk)]))
                pt.extend(m_blk)
                d = list(struct.unpack("<8I", _pad_block(m_blk, 32)))
                rw = _feistel_swap(state[:8])
                state = [rw[j] ^ d[j] for j in range(8)] + state[8:]
                state = _rate_whitening(state)
                state = sparkle_perm(state, steps)
        k_words = struct.unpack("<4I", self.key)
        expected = struct.pack("<4I", *(state[8 + j] ^ k_words[j] for j in range(4)))
        if expected != tag:
            raise ValueError("Schwaemm256-128 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Schwaemm256-128 ciphertext+tag must be at least 16 bytes")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["SchwaemmCipher"]
