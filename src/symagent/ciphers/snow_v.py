"""Reference implementation of SNOW-V (Ekdahl et al., ToSC 2019 / 3GPP TS 35.240 256-NEA4).

SNOW-V is a 256-bit key, 128-bit IV stream cipher designed for 5G/6G communication
environments, combining two 256-bit circular LFSRs over GF(2^16) (LFSR-A and LFSR-B)
with a 3x128-bit Finite State Machine driven by two full AES encryption rounds.
"""
from __future__ import annotations

import struct
from typing import Optional

from Crypto.Cipher import AES

# Standard AES S-box & round helper (SubBytes -> ShiftRows -> MixColumns ^ key)
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_SIGMA = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def aes_enc_round(state: bytes, rkey: bytes = bytes(16)) -> bytes:
    """Single AES encryption round: MixColumns(ShiftRows(SubBytes(state))) ^ rkey."""
    s = [_AES_SBOX[b] for b in state]
    # ShiftRows (column-major layout: index = 4*col + row)
    sr = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    out = bytearray(16)
    for c in range(4):
        a0, a1, a2, a3 = sr[4 * c], sr[4 * c + 1], sr[4 * c + 2], sr[4 * c + 3]
        t = a0 ^ a1 ^ a2 ^ a3
        out[4 * c] = a0 ^ t ^ _xtime(a0 ^ a1) ^ rkey[4 * c]
        out[4 * c + 1] = a1 ^ t ^ _xtime(a1 ^ a2) ^ rkey[4 * c + 1]
        out[4 * c + 2] = a2 ^ t ^ _xtime(a2 ^ a3) ^ rkey[4 * c + 2]
        out[4 * c + 3] = a3 ^ t ^ _xtime(a3 ^ a0) ^ rkey[4 * c + 3]
    return bytes(out)


def _mul_x(v: int, c: int) -> int:
    return (((v << 1) ^ c) & 0xFFFF) if (v & 0x8000) else ((v << 1) & 0xFFFF)


def _mul_x_inv(v: int, d: int) -> int:
    return ((v >> 1) ^ d) if (v & 1) else (v >> 1)


def _add32_128(a: bytes, b: bytes) -> bytes:
    wa = struct.unpack("<4I", a)
    wb = struct.unpack("<4I", b)
    return struct.pack("<4I", *((wa[i] + wb[i]) & 0xFFFFFFFF for i in range(4)))


def _xor128(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class SnowVCipher:
    """SNOW-V 256-bit stream cipher (Ekdahl et al., ToSC 2019 / 3GPP TS 35.240)."""

    key_sizes = (32,)
    nonce_sizes = (16,)
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes, variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("SNOW-V key must be 32 bytes (256 bits)")
        if len(nonce) != 16:
            raise ValueError("SNOW-V IV must be 16 bytes (128 bits)")
        if counter < 0:
            raise ValueError("counter must be non-negative")
        self._key = key
        self._nonce = nonce
        self._counter = counter
        self.variant = variant or "SNOW-V"
        self.A = [0] * 16
        self.B = [0] * 16
        self.R1 = bytes(16)
        self.R2 = bytes(16)
        self.R3 = bytes(16)
        self._reset()

    def _reset(self) -> None:
        k_words = struct.unpack("<16H", self._key)
        iv_words = struct.unpack("<8H", self._nonce)
        # Load IV into A[0..7], K[0..7] into A[8..15], 0 into B[0..7], K[8..15] into B[8..15]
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
        A, B = self.A, self.B
        for _ in range(8):
            u = _mul_x(A[0], 0x990F) ^ A[1] ^ _mul_x_inv(A[8], 0xCC87) ^ B[0]
            v = _mul_x(B[0], 0xC963) ^ B[3] ^ _mul_x_inv(B[8], 0xE4B1) ^ A[0]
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
