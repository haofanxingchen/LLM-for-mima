"""Reference implementation of Grain-128.

Grain-128 is a 128-bit-key stream cipher with a 96-bit IV, a 128-bit
LFSR, a 128-bit NFSR and 256 initialization clocks.  The implementation
follows the eSTREAM reference code and its bit ordering.
"""

from __future__ import annotations


def _bits_lsb(data: bytes) -> list[int]:
    out = []
    for byte in data:
        for shift in range(8):
            out.append((byte >> shift) & 1)
    return out


class Grain128Cipher:
    key_sizes = (16,)
    nonce_sizes = (12,)
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Grain-128 key must be 16 bytes")
        if len(nonce) != 12:
            raise ValueError("Grain-128 IV must be 12 bytes")
        if counter < 0:
            raise ValueError("counter must be non-negative")
        self._key = key
        self._nonce = nonce
        self._counter = counter
        self._reset()

    def _reset(self) -> None:
        key_bits = _bits_lsb(self._key)
        iv_bits = _bits_lsb(self._nonce)
        self.lfsr = [0] * 128
        self.nfsr = list(key_bits)
        for i in range(96):
            self.lfsr[i] = iv_bits[i]
        for i in range(96, 128):
            self.lfsr[i] = 1
        for _ in range(256):
            z = self._clock(initializing=True)
            self.lfsr[-1] ^= z
            self.nfsr[-1] ^= z
        for _ in range(self._counter * 64):
            self._clock(initializing=False)

    def _clock(self, initializing: bool) -> int:
        lfsr = self.lfsr
        nfsr = self.nfsr
        h = (
            (nfsr[12] & lfsr[8])
            ^ (lfsr[13] & lfsr[20])
            ^ (nfsr[95] & lfsr[42])
            ^ (lfsr[60] & lfsr[79])
            ^ (nfsr[12] & nfsr[95] & lfsr[95])
        )
        z = h ^ lfsr[93]
        for index in (2, 15, 36, 45, 64, 73, 89):
            z ^= nfsr[index]

        lfsr_fb = lfsr[96] ^ lfsr[81] ^ lfsr[70] ^ lfsr[38] ^ lfsr[7] ^ lfsr[0]
        nfsr_fb = (
            lfsr[0] ^ nfsr[96] ^ nfsr[91] ^ nfsr[56] ^ nfsr[26] ^ nfsr[0]
            ^ (nfsr[84] & nfsr[68])
            ^ (nfsr[67] & nfsr[3])
            ^ (nfsr[65] & nfsr[61])
            ^ (nfsr[59] & nfsr[27])
            ^ (nfsr[48] & nfsr[40])
            ^ (nfsr[18] & nfsr[17])
            ^ (nfsr[13] & nfsr[11])
        )
        self.lfsr = lfsr[1:] + [lfsr_fb]
        self.nfsr = nfsr[1:] + [nfsr_fb]
        return z

    def _keystream(self, length: int) -> bytes:
        out = bytearray(length)
        for i in range(length):
            value = 0
            for bit in range(8):
                value |= self._clock(initializing=False) << bit
            out[i] = value
        return bytes(out)

    def encrypt_bytes(self, data: bytes) -> bytes:
        self._reset()
        stream = self._keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, stream))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
