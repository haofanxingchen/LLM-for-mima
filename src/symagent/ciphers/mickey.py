"""MICKEY 2.0 stream cipher reference implementation (eSTREAM Hardware Portfolio Winner).

Designed by Steve Babbage & Matthew Dodd (eSTREAM Final Hardware Portfolio):
- 80-bit key, variable 0..80-bit IV, two 100-bit mutually irregularly clocked
  registers R (linear Galois-LFSR) and S (nonlinear NLFSR)
- Exact eSTREAM MICKEY 2.0 specification (RTAPS, COMP0, COMP1, FB0, FB1) & KATs.
"""
from __future__ import annotations

from typing import List, Optional

_RTAPS = (
    0, 1, 3, 4, 5, 6, 9, 12, 13, 16, 19, 20, 21, 22, 25, 28, 37, 38, 41, 42,
    45, 46, 50, 52, 54, 56, 58, 60, 61, 63, 64, 65, 66, 67, 71, 72, 79, 80,
    81, 82, 87, 88, 89, 90, 91, 92, 94, 95, 96, 97,
)

_COMP0_POS = {
    4, 5, 9, 11, 12, 13, 14, 16, 19, 21, 23, 25, 27, 29, 30, 32, 35, 43, 45,
    47, 49, 54, 56, 59, 60, 61, 62, 65, 67, 69, 70, 71, 72, 73, 74, 75, 76,
    77, 79, 81, 82, 83, 84, 85, 86, 88, 90, 97, 98,
}

_COMP1_POS = {
    1, 3, 4, 7, 9, 10, 11, 12, 15, 17, 21, 22, 24, 26, 27, 28, 30, 31, 32,
    33, 37, 38, 40, 42, 43, 44, 49, 53, 55, 56, 57, 61, 62, 63, 64, 65, 66,
    68, 70, 71, 72, 74, 75, 76, 77, 81, 86, 87, 88, 92, 95, 96,
}

# Exact 100-bit FB0 & FB1 vectors from Babbage & Dodd MICKEY 2.0 specification (bit 0 = MSB of byte 0)
_FB0_BYTES = (0xF5, 0xFE, 0x5F, 0xF9, 0x81, 0xC9, 0x52, 0xF5, 0x40, 0x1A, 0x37, 0x39, 0x80)
_FB1_BYTES = (0xEE, 0x1D, 0x31, 0x32, 0xC6, 0x0D, 0x88, 0x92, 0xD4, 0xA3, 0xDF, 0x02, 0x10)


def _unpack_100(arr: tuple[int, ...]) -> tuple[int, ...]:
    return tuple((arr[i >> 3] >> (7 - (i & 7))) & 1 for i in range(100))


_R_MASK = tuple(1 if i in _RTAPS else 0 for i in range(100))
_COMP0 = tuple(1 if i in _COMP0_POS else 0 for i in range(100))
_COMP1 = tuple(1 if i in _COMP1_POS else 0 for i in range(100))
_FB0 = _unpack_100(_FB0_BYTES)
_FB1 = _unpack_100(_FB1_BYTES)


class MickeyCipher:
    """MICKEY 2.0 eSTREAM Hardware Portfolio Winner stream cipher (10B key, 0..10B IV)."""

    key_bytes = 10

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 10:
            raise ValueError("MICKEY 2.0 requires a 10-byte (80-bit) key")
        if len(nonce) > 10:
            nonce = nonce[:10]
        self.key = key
        self.nonce = nonce
        self.variant = variant or "MICKEY-2.0"
        self._r: List[int] = [0] * 100
        self._s: List[int] = [0] * 100
        self._setup()

    def _clock_r(self, input_bit: int, control_bit: int) -> None:
        r = self._r
        fb = r[99] ^ input_bit
        nr = [0] * 100
        if control_bit == 0:
            for i in range(1, 100):
                nr[i] = r[i - 1]
        else:
            nr[0] = r[0]
            for i in range(1, 100):
                nr[i] = r[i - 1] ^ r[i]
        if fb:
            for i in range(100):
                nr[i] ^= _R_MASK[i]
        self._r = nr

    def _clock_s(self, input_bit: int, control_bit: int) -> None:
        s = self._s
        fb = s[99] ^ input_bit
        s_hat = [0] * 100
        s_hat[0] = 0
        for i in range(1, 99):
            s_hat[i] = s[i - 1] ^ ((s[i] ^ _COMP0[i]) & (s[i + 1] ^ _COMP1[i]))
        s_hat[99] = s[98]
        fb_vec = _FB1 if control_bit else _FB0
        if fb:
            for i in range(100):
                s_hat[i] ^= fb_vec[i]
        self._s = s_hat

    def _clock_kg(self, mixing: bool, input_bit: int) -> int:
        z = self._r[0] ^ self._s[0]
        ctrl_r = self._s[34] ^ self._r[67]
        ctrl_s = self._s[67] ^ self._r[33]
        in_r = (input_bit ^ self._s[50]) if mixing else input_bit
        self._clock_r(in_r, ctrl_r)
        self._clock_s(input_bit, ctrl_s)
        return z

    def _setup(self) -> None:
        self._r = [0] * 100
        self._s = [0] * 100
        # Load IV bits (MSB first per byte per MICKEY 2.0 reference)
        for byte in self.nonce:
            for bit_pos in range(7, -1, -1):
                self._clock_kg(True, (byte >> bit_pos) & 1)
        # Load 80-bit key (MSB first per byte)
        for byte in self.key:
            for bit_pos in range(7, -1, -1):
                self._clock_kg(True, (byte >> bit_pos) & 1)
        # Preclock 100 times
        for _ in range(100):
            self._clock_kg(True, 0)

    def keystream(self, nbytes: int) -> bytes:
        c = MickeyCipher(self.key, self.nonce, variant=self.variant)
        out = bytearray(nbytes)
        for i in range(nbytes):
            b = 0
            for _ in range(8):
                b = (b << 1) | c._clock_kg(False, 0)
            out[i] = b
        return bytes(out)

    def encrypt(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    decrypt = encrypt

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt(bytes.fromhex(pt_hex)).hex()

    decrypt_hex = encrypt_hex
