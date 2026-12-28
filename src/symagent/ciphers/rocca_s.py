"""Reference implementation of Rocca-S (Nakano, Fukushima & Isobe, ESORICS 2023 / draft-nakano-rocca-s).

Rocca-S is an ultra-high-speed 256-bit key, 128-bit nonce, 256-bit tag AEAD cipher
designed for 6G systems using a 7x128-bit state updated by parallel AES-NI rounds.
"""
from __future__ import annotations

import struct
from typing import Optional, Tuple

from .snow_v import aes_enc_round, _xor128

Z0 = bytes.fromhex("cd65ef239144377122ae28d7982f8a42")
Z1 = bytes.fromhex("bcdb8981a5dbb5e92f3b4deccffbc0b5")


def _pad128(data: bytes) -> bytes:
    if len(data) == 16:
        return data
    return data + bytes(16 - len(data))


def _pad256(data: bytes) -> bytes:
    rem = len(data) % 32
    if rem == 0:
        return data
    return data + bytes(32 - rem)


def _round(S: list[bytes], X0: bytes, X1: bytes) -> list[bytes]:
    return [
        _xor128(S[6], S[1]),
        aes_enc_round(S[0], X0),
        aes_enc_round(S[1], S[0]),
        aes_enc_round(S[2], S[6]),
        aes_enc_round(S[3], X1),
        aes_enc_round(S[4], S[3]),
        aes_enc_round(S[5], S[4]),
    ]


class RoccaSCipher:
    """Rocca-S 256-bit AEAD cipher (ESORICS 2023 / IETF draft-nakano-rocca-s)."""

    key_sizes = (32,)
    nonce_sizes = (16,)
    block_bytes = 32
    tag_bytes = 32

    def __init__(self, key: bytes, nonce: bytes, variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("Rocca-S key must be 32 bytes (256 bits)")
        if len(nonce) != 16:
            raise ValueError("Rocca-S nonce must be 16 bytes (128 bits)")
        self.key = key
        self.nonce = nonce
        self.variant = variant or "Rocca-S"

    def _init_state(self) -> list[bytes]:
        k0, k1 = self.key[:16], self.key[16:]
        n = _pad128(self.nonce)
        S = [k1, n, Z0, k0, Z1, _xor128(n, k1), bytes(16)]
        for _ in range(16):
            S = _round(S, Z0, Z1)
        S[0] = _xor128(S[0], k0)
        S[1] = _xor128(S[1], k0)
        S[2] = _xor128(S[2], k1)
        S[3] = _xor128(S[3], k0)
        S[4] = _xor128(S[4], k0)
        S[5] = _xor128(S[5], k1)
        S[6] = _xor128(S[6], k1)
        return S

    def _absorb_ad(self, S: list[bytes], ad: bytes) -> list[bytes]:
        if not ad:
            return S
        padded = _pad256(ad)
        for i in range(0, len(padded), 32):
            S = _round(S, padded[i:i + 16], padded[i + 16:i + 32])
        return S

    def _finalize(self, S: list[bytes], ad_bits: int, msg_bits: int) -> bytes:
        ad_blk = struct.pack("<QQ", ad_bits, 0)
        msg_blk = struct.pack("<QQ", msg_bits, 0)
        for _ in range(16):
            S = _round(S, ad_blk, msg_blk)
        t0 = _xor128(_xor128(S[0], S[1]), _xor128(S[2], S[3]))
        t1 = _xor128(_xor128(S[4], S[5]), S[6])
        return t0 + t1

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        S = self._init_state()
        S = self._absorb_ad(S, aad)
        out = bytearray()
        n = len(plaintext)
        full = (n // 32) * 32
        for i in range(0, full, 32):
            m0, m1 = plaintext[i:i + 16], plaintext[i + 16:i + 32]
            c0 = _xor128(aes_enc_round(_xor128(S[3], S[5]), S[0]), m0)
            c1 = _xor128(aes_enc_round(_xor128(S[4], S[6]), S[2]), m1)
            out.extend(c0)
            out.extend(c1)
            S = _round(S, m0, m1)
        if full < n:
            tail = plaintext[full:]
            padded = tail + bytes(32 - len(tail))
            m0, m1 = padded[:16], padded[16:]
            c0 = _xor128(aes_enc_round(_xor128(S[3], S[5]), S[0]), m0)
            c1 = _xor128(aes_enc_round(_xor128(S[4], S[6]), S[2]), m1)
            out.extend((c0 + c1)[:len(tail)])
            S = _round(S, m0, m1)
        tag = self._finalize(S, len(aad) * 8, n * 8)
        return bytes(out), tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        S = self._init_state()
        S = self._absorb_ad(S, aad)
        out = bytearray()
        n = len(ciphertext)
        full = (n // 32) * 32
        for i in range(0, full, 32):
            c0, c1 = ciphertext[i:i + 16], ciphertext[i + 16:i + 32]
            m0 = _xor128(aes_enc_round(_xor128(S[3], S[5]), S[0]), c0)
            m1 = _xor128(aes_enc_round(_xor128(S[4], S[6]), S[2]), c1)
            out.extend(m0)
            out.extend(m1)
            S = _round(S, m0, m1)
        if full < n:
            tail = ciphertext[full:]
            ks = aes_enc_round(_xor128(S[3], S[5]), S[0]) + aes_enc_round(_xor128(S[4], S[6]), S[2])
            m_tail = bytes(a ^ b for a, b in zip(tail, ks[:len(tail)]))
            out.extend(m_tail)
            padded = m_tail + bytes(32 - len(m_tail))
            S = _round(S, padded[:16], padded[16:])
        expected = self._finalize(S, len(aad) * 8, n * 8)
        if expected != tag:
            raise ValueError("Rocca-S authentication tag mismatch")
        return bytes(out)

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        ct, tag = self.seal(data, aad)
        return ct + tag

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 32:
            raise ValueError("Rocca-S ciphertext+tag must be at least 32 bytes")
        return self.open(data[:-32], data[-32:], aad)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
