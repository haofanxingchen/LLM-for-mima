"""Reference implementation of Trivium.

Trivium is an 80-bit-key stream cipher with an 80-bit IV and a 288-bit
state.  The implementation follows the eSTREAM specification and uses
the eSTREAM bit ordering.
"""

from __future__ import annotations


class TriviumCipher:
    key_sizes = (10,)
    nonce_sizes = (10,)
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes, counter: int = 0):
        if len(key) != 10:
            raise ValueError("Trivium key must be 10 bytes")
        if len(nonce) != 10:
            raise ValueError("Trivium IV must be 10 bytes")
        if counter < 0:
            raise ValueError("counter must be non-negative")
        self._key = key
        self._nonce = nonce
        self._counter = counter
        self._reset()

    def _reset(self) -> None:
        key = self._key
        nonce = self._nonce
        self.state = [0] * 288
        key_bits = []
        for byte in reversed(key):
            for shift in range(7, -1, -1):
                key_bits.append((byte >> shift) & 1)
        iv_bits = []
        for byte in reversed(nonce):
            for shift in range(7, -1, -1):
                iv_bits.append((byte >> shift) & 1)
        for i in range(80):
            self.state[i] = key_bits[i]
            self.state[93 + i] = iv_bits[i]
        self.state[285] = self.state[286] = self.state[287] = 1
        for _ in range(4 * 288):
            self._clock()
        for _ in range(self._counter * 64):
            self._clock()

    def _clock(self) -> int:
        state = self.state
        t1 = state[65] ^ state[92]
        t2 = state[161] ^ state[176]
        t3 = state[242] ^ state[287]
        out = t1 ^ t2 ^ t3

        t1 ^= (state[90] & state[91]) ^ state[170]
        t2 ^= (state[174] & state[175]) ^ state[263]
        t3 ^= (state[285] & state[286]) ^ state[68]

        state[1:93] = state[0:92]
        state[0] = t3
        state[94:177] = state[93:176]
        state[93] = t1
        state[178:288] = state[177:287]
        state[177] = t2
        return out

    def _keystream(self, length: int) -> bytes:
        out = bytearray(length)
        for i in range(length):
            value = 0
            for bit in range(8):
                value |= self._clock() << bit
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
