"""Reference implementation of the Gimli permutation and Gimli-Hash.

Gimli is a 384-bit permutation with 24 rounds.  Gimli-Hash uses a
16-byte rate sponge and produces a 32-byte digest.  The implementation
follows the CHES 2017 specification and the corrected test vectors.
"""

from __future__ import annotations

MASK32 = 0xFFFFFFFF


def _rol(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (32 - amount))) & MASK32


def _permutation_words(words, rounds: int = 24):
    """Gimli permutation core on 12 32-bit words (supports bit-expression words)."""
    words = list(words)
    rounds = max(0, min(int(rounds), 24))
    for round_no in range(24, 24 - rounds, -1):
        for column in range(4):
            x = _rol(words[column], 24)
            y = _rol(words[4 + column], 9)
            z = words[8 + column]
            words[8 + column] = (x ^ (z << 1) ^ ((y & z) << 2)) & MASK32
            words[4 + column] = (y ^ x ^ ((x | z) << 1)) & MASK32
            words[column] = (z ^ y ^ ((x & y) << 3)) & MASK32
        if round_no % 4 == 0:
            words[0], words[1] = words[1], words[0]
            words[2], words[3] = words[3], words[2]
            words[0] ^= 0x9E377900 ^ round_no
            words[0] &= MASK32
        elif round_no % 4 == 2:
            words[0], words[2] = words[2], words[0]
            words[1], words[3] = words[3], words[1]
    return words


def _permutation(state: bytearray) -> None:
    words = [int.from_bytes(state[4 * i:4 * i + 4], "little") for i in range(12)]
    words = _permutation_words(words, 24)
    for i, word in enumerate(words):
        state[4 * i:4 * i + 4] = word.to_bytes(4, "little")


class GimliHash:
    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: str = "Gimli-Hash", counter: int = 0):
        if key:
            raise ValueError("Gimli-Hash does not take a key")
        self.rate = 16

    def digest(self, data: bytes) -> bytes:
        state = bytearray(48)
        offset = 0
        while len(data) - offset >= self.rate:
            for i in range(self.rate):
                state[i] ^= data[offset + i]
            _permutation(state)
            offset += self.rate
        tail = data[offset:]
        for i, byte in enumerate(tail):
            state[i] ^= byte
        state[len(tail)] ^= 0x1F
        state[15] ^= 0x80
        _permutation(state)
        return self._squeeze(state)

    def _squeeze(self, state: bytearray) -> bytes:
        out = bytearray(state[:16])
        _permutation(state)
        out.extend(state[:16])
        return bytes(out)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()


class GimliPermutation:
    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 48

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: str = "Gimli", counter: int = 0):
        if key:
            raise ValueError("Gimli permutation does not take a key")

    def digest(self, data: bytes) -> bytes:
        if len(data) != 48:
            raise ValueError("Gimli permutation input must be 48 bytes")
        state = bytearray(data)
        _permutation(state)
        return bytes(state)

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
