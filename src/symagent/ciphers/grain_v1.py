"""Grain v1 Hardware Stream Cipher (Hell, Johansson & Meier, eSTREAM Hardware Winner).

80-bit key, 64-bit IV, 80-bit LFSR + 80-bit NFSR + nonlinear filter function h(x),
160 initialization clocks with output feedback into both registers.
Matches the official eSTREAM Grain v1 specification and test vectors bit-for-bit.
"""

from __future__ import annotations

from typing import List

from .base import BlockCipher


class GrainV1Cipher(BlockCipher):
    """eSTREAM Hardware Portfolio Winner Grain v1 (80-bit key, 64-bit IV)."""

    block_bytes = 10
    key_bytes = 10

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, counter: int = 0):
        if len(key) != 10:
            raise ValueError("Grain v1 key must be 10 bytes (80 bits)")
        self.key = key
        self.iv = nonce if len(nonce) == 8 else bytes(8)

    @staticmethod
    def _init_state(key10: bytes, iv8: bytes) -> tuple[List[int], List[int]]:
        # Little-endian bit extraction per byte (eSTREAM Grain v1 spec Section 2.1)
        nfsr = [(key10[i // 8] >> (i % 8)) & 1 for i in range(80)]
        lfsr = [(iv8[i // 8] >> (i % 8)) & 1 for i in range(64)] + [1] * 16
        return lfsr, nfsr

    @staticmethod
    def _output_bit(lfsr: List[int], nfsr: List[int]) -> int:
        x0, x1, x2, x3, x4 = lfsr[3], lfsr[25], lfsr[46], lfsr[64], nfsr[63]
        h = (
            x1 ^ x4 ^ (x0 & x3) ^ (x2 & x3) ^ (x3 & x4)
            ^ (x0 & x1 & x2) ^ (x0 & x2 & x3) ^ (x0 & x2 & x4)
            ^ (x1 & x2 & x4) ^ (x2 & x3 & x4)
        )
        lin_mask = (
            nfsr[1] ^ nfsr[2] ^ nfsr[4] ^ nfsr[10] ^ nfsr[31] ^ nfsr[43] ^ nfsr[56]
        )
        return (h ^ lin_mask) & 1

    @staticmethod
    def _clock(lfsr: List[int], nfsr: List[int], feedback: int = 0) -> int:
        out = GrainV1Cipher._output_bit(lfsr, nfsr)
        # LFSR feedback polynomial: s_{i+80} = s_{i+62} ^ s_{i+51} ^ s_{i+38} ^ s_{i+23} ^ s_{i+13} ^ s_i
        l_fb = (
            lfsr[62] ^ lfsr[51] ^ lfsr[38] ^ lfsr[23] ^ lfsr[13] ^ lfsr[0] ^ feedback
        ) & 1
        # NFSR feedback g(b) (Grain v1 specification Section 2)
        b = nfsr
        g = (
            b[0] ^ b[62] ^ b[60] ^ b[52] ^ b[45] ^ b[37] ^ b[33] ^ b[28] ^ b[21] ^ b[14] ^ b[9]
            ^ (b[63] & b[60]) ^ (b[37] & b[33]) ^ (b[15] & b[9])
            ^ (b[60] & b[52] & b[45]) ^ (b[33] & b[28] & b[21])
            ^ (b[63] & b[45] & b[28] & b[9]) ^ (b[60] & b[52] & b[37] & b[33])
            ^ (b[63] & b[60] & b[21] & b[15])
            ^ (b[63] & b[60] & b[52] & b[45] & b[37])
            ^ (b[33] & b[28] & b[21] & b[15] & b[9])
            ^ (b[52] & b[45] & b[37] & b[33] & b[28] & b[21])
        )
        n_fb = (lfsr[0] ^ g ^ feedback) & 1
        lfsr.pop(0)
        lfsr.append(l_fb)
        nfsr.pop(0)
        nfsr.append(n_fb)
        return out

    def keystream(self, iv8: bytes, n_bytes: int = 10) -> bytes:
        if len(iv8) != 8:
            raise ValueError("Grain v1 IV must be 8 bytes (64 bits)")
        lfsr, nfsr = self._init_state(self.key, iv8)
        for _ in range(160):
            z = self._output_bit(lfsr, nfsr)
            self._clock(lfsr, nfsr, feedback=z)
        out = bytearray(n_bytes)
        for bit_idx in range(n_bytes * 8):
            z = self._clock(lfsr, nfsr, feedback=0)
            out[bit_idx // 8] |= (z << (bit_idx % 8))
        return bytes(out)

    def encrypt_block(self, block: bytes) -> bytes:
        ks = self.keystream(self.iv, len(block) or 10)
        return bytes(a ^ b for a, b in zip(block, ks)) if block else ks

    def decrypt_block(self, block: bytes) -> bytes:
        return self.encrypt_block(block)
