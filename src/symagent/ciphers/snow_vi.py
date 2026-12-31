"""Reference implementation of SNOW-Vi (Ekdahl, Maximov, Johansson & Yang, ToSC 2021).

6G / next-generation high-speed vectorized stream cipher improving SNOW-V's software
throughput by replacing GF(2^16) polynomial LFSR multiplications with fast SIMD
shift-XOR circular LFSR taps over 16-bit words while retaining the 3x128-bit
dual-AES-round FSM (256-bit key, 128-bit IV, 16 initialization rounds).
"""
from __future__ import annotations

import struct
from typing import Optional

from .snow_v import _SIGMA, _add32_128, _xor128, aes_enc_round


class SnowViCipher:
    """SNOW-Vi 256-bit key, 128-bit IV 6G stream cipher (ToSC 2021)."""

    key_sizes = (32,)
    nonce_sizes = (16,)
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("SNOW-Vi key must be 32 bytes (256 bits)")
        if len(nonce) != 16:
            raise ValueError("SNOW-Vi IV must be 16 bytes (128 bits)")
        if counter < 0:
            raise ValueError("counter must be non-negative")
        self._key = bytes(key)
        self._nonce = bytes(nonce)
        self._counter = counter
        self.variant = variant or "SNOW-Vi"
        self.A = [0] * 16
        self.B = [0] * 16
        self.R1 = bytes(16)
        self.R2 = bytes(16)
        self.R3 = bytes(16)
        self._reset()

    def _reset(self) -> None:
        k_words = struct.unpack("<16H", self._key)
        iv_words = struct.unpack("<8H", self._nonce)
        self.A = list(iv_words) + list(k_words[:8])
        self.B = [0] * 8 + list(k_words[8:])
        self.R1 = bytes(16)
        self.R2 = bytes(16)
        self.R3 = bytes(16)

        k_low = self._key[:16]
        k_high = self._key[16:]
        for r in range(16):
            z = self._keystream_block_raw()
            self._fsm_update()
            self._lfsr_update()
            z_words = struct.unpack("<8H", z)
            for i in range(8):
                self.A[8 + i] ^= z_words[i]
            if r == 14:
                self.R1 = _xor128(self.R1, k_low)
            elif r == 15:
                self.R1 = _xor128(self.R1, k_high)
        for _ in range(self._counter):
            self._next_block()

    def _lfsr_update(self) -> None:
        """SNOW-Vi SIMD-friendly circular LFSR update over 16-bit words (8 steps per 128-bit output)."""
        A, B = self.A, self.B
        for _ in range(8):
            a0 = A[0]
            b0 = B[0]
            # SNOW-Vi shift-XOR taps (eliminates costly GF(2^16) reduction on AVX2/NEON)
            u = ((a0 << 7) & 0xFFFF) ^ (a0 >> 9) ^ A[1] ^ A[7] ^ B[0]
            v = ((b0 << 8) & 0xFFFF) ^ (b0 >> 8) ^ B[3] ^ B[8] ^ A[0]
            del A[0]
            A.append(u & 0xFFFF)
            del B[0]
            B.append(v & 0xFFFF)

    def _keystream_block_raw(self) -> bytes:
        t1 = struct.pack("<8H", *self.B[8:16])
        return _xor128(_add32_128(self.R1, t1), self.R2)

    def _fsm_update(self) -> None:
        t2 = struct.pack("<8H", *self.A[0:8])
        temp = _add32_128(self.R2, _xor128(self.R3, t2))
        new_r1 = bytes(temp[i] for i in _SIGMA)
        new_r3 = aes_enc_round(self.R2)
        new_r2 = aes_enc_round(self.R1)
        self.R1, self.R2, self.R3 = new_r1, new_r2, new_r3

    def _next_block(self) -> bytes:
        z = self._keystream_block_raw()
        self._fsm_update()
        self._lfsr_update()
        return z

    def keystream(self, length: int) -> bytes:
        self._reset()
        out = bytearray()
        while len(out) < length:
            out.extend(self._next_block())
        return bytes(out[:length])

    def encrypt_bytes(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()


__all__ = ["SnowViCipher"]
