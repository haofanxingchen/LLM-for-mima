"""Reference implementation of original Rocca (Nakano, Fukushima, Isobe, Minematsu et al., ToSC 2021).

Ultra-high-throughput 6G AES-NI AEAD using an 8x128-bit state (1024-bit) updated
by 4 parallel AES encryption rounds per 256-bit block, with 256-bit key, 128-bit nonce,
128-bit tag, and 20-round initialization / finalization. Retained alongside Rocca-S
(2023) to contrast original key-recovery & committing vulnerabilities (ToSC 2022/2024).
"""
from __future__ import annotations

import struct
from typing import Optional, Tuple

from .snow_v import aes_enc_round, _xor128

Z0 = bytes.fromhex("428a2f98d728ae227137449123ef65cd")
Z1 = bytes.fromhex("b5c0fbcfec4d3b2fe9b5dba58189dbbc")


def _pad256(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + bytes(32 - rem)


def _rocca_round(S: list[bytes], X0: bytes, X1: bytes) -> list[bytes]:
    return [
        _xor128(S[7], X0),
        aes_enc_round(S[0], S[7]),
        _xor128(S[1], S[6]),
        aes_enc_round(S[2], S[1]),
        _xor128(S[3], X1),
        aes_enc_round(S[4], S[3]),
        aes_enc_round(S[5], S[4]),
        _xor128(S[0], S[6]),
    ]


class RoccaCipher:
    """Original Rocca 256-bit key / 128-bit nonce / 128-bit tag 6G AEAD (ToSC 2021)."""

    key_sizes = (32,)
    nonce_sizes = (16,)
    block_bytes = 32
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("Rocca key must be 32 bytes (256 bits)")
        self.key = bytes(key)
        self.nonce = nonce if len(nonce) == 16 else (bytes(nonce) + bytes(16))[:16]
        self.variant = variant or "Rocca"

    def _init_state(self) -> list[bytes]:
        k0, k1 = self.key[:16], self.key[16:]
        n = self.nonce
        S = [k1, n, Z0, Z1, _xor128(n, k1), bytes(16), k0, bytes(16)]
        for _ in range(20):
            S = _rocca_round(S, Z0, Z1)
        return S

    def _absorb_ad(self, S: list[bytes], ad: bytes) -> list[bytes]:
        if not ad:
            return S
        padded = _pad256(ad)
        for i in range(0, len(padded), 32):
            S = _rocca_round(S, padded[i : i + 16], padded[i + 16 : i + 32])
        return S

    def _finalize(self, S: list[bytes], ad_bits: int, msg_bits: int) -> bytes:
        ad_blk = struct.pack("<QQ", ad_bits, 0)
        msg_blk = struct.pack("<QQ", msg_bits, 0)
        for _ in range(20):
            S = _rocca_round(S, ad_blk, msg_blk)
        tag = bytes(16)
        for blk in S:
            tag = _xor128(tag, blk)
        return tag

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        S = self._init_state()
        S = self._absorb_ad(S, aad)
        out = bytearray()
        n = len(plaintext)
        full = (n // 32) * 32
        for i in range(0, full, 32):
            m0, m1 = plaintext[i : i + 16], plaintext[i + 16 : i + 32]
            c0 = _xor128(aes_enc_round(S[1], S[5]), m0)
            c1 = _xor128(aes_enc_round(_xor128(S[0], S[4]), S[2]), m1)
            out.extend(c0 + c1)
            S = _rocca_round(S, m0, m1)
        if full < n:
            tail = plaintext[full:]
            padded = tail + bytes(32 - len(tail))
            m0, m1 = padded[:16], padded[16:]
            c0 = _xor128(aes_enc_round(S[1], S[5]), m0)
            c1 = _xor128(aes_enc_round(_xor128(S[0], S[4]), S[2]), m1)
            out.extend((c0 + c1)[: len(tail)])
            S = _rocca_round(S, m0, m1)
        tag = self._finalize(S, len(aad) * 8, n * 8)
        return bytes(out), tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        S = self._init_state()
        S = self._absorb_ad(S, aad)
        out = bytearray()
        n = len(ciphertext)
        full = (n // 32) * 32
        for i in range(0, full, 32):
            c0, c1 = ciphertext[i : i + 16], ciphertext[i + 16 : i + 32]
            m0 = _xor128(aes_enc_round(S[1], S[5]), c0)
            m1 = _xor128(aes_enc_round(_xor128(S[0], S[4]), S[2]), c1)
            out.extend(m0 + m1)
            S = _rocca_round(S, m0, m1)
        if full < n:
            tail = ciphertext[full:]
            k0 = aes_enc_round(S[1], S[5])
            k1 = aes_enc_round(_xor128(S[0], S[4]), S[2])
            ks = k0 + k1
            m_tail = bytes(c ^ k for c, k in zip(tail, ks[: len(tail)]))
            out.extend(m_tail)
            padded = m_tail + bytes(32 - len(m_tail))
            S = _rocca_round(S, padded[:16], padded[16:])
        expected = self._finalize(S, len(aad) * 8, n * 8)
        if expected != tag:
            raise ValueError("Rocca authentication tag mismatch")
        return bytes(out)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Rocca ciphertext+tag must be at least 16 bytes")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["RoccaCipher"]
