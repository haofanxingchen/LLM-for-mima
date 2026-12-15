"""Stream-cipher adapters backed by PyCryptodome.

The verification pipeline treats block ciphers as ``encrypt_block`` /
``decrypt_block`` and hashes as ``digest_hex``.  Stream ciphers use the same
``encrypt_hex`` / ``decrypt_hex`` entry points but keep a nonce and an optional
64-byte block counter.
"""

from __future__ import annotations

from Crypto.Cipher import ChaCha20, Salsa20


MASK32 = 0xFFFFFFFF


def _rol32(value: int, n: int) -> int:
    n %= 32
    return ((value << n) | (value >> (32 - n))) & MASK32


def chacha20_quarter_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    """RFC 8439 ChaCha20 quarter-round (works with bit-expression words too)."""
    a = (a + b) & MASK32
    d = _rol32(d ^ a, 16)
    c = (c + d) & MASK32
    b = _rol32(b ^ c, 12)
    a = (a + b) & MASK32
    d = _rol32(d ^ a, 8)
    c = (c + d) & MASK32
    b = _rol32(b ^ c, 7)
    return a, b, c, d


def salsa20_quarter_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    """Salsa20 quarter-round."""
    b ^= _rol32((a + d) & MASK32, 7)
    c ^= _rol32((b + a) & MASK32, 9)
    d ^= _rol32((c + b) & MASK32, 13)
    a ^= _rol32((d + c) & MASK32, 18)
    return a & MASK32, b & MASK32, c & MASK32, d & MASK32


class StreamCipher:
    key_sizes: tuple[int, ...] = ()
    nonce_sizes: tuple[int, ...] = ()
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes, counter: int = 0):
        if len(key) not in self.key_sizes:
            raise ValueError(
                f"{self.__class__.__name__} key must be one of {sorted(self.key_sizes)} bytes"
            )
        if len(nonce) not in self.nonce_sizes:
            raise ValueError(
                f"{self.__class__.__name__} nonce must be one of {sorted(self.nonce_sizes)} bytes"
            )
        if counter < 0:
            raise ValueError("counter must be non-negative")
        self.key = key
        self.nonce = nonce
        self.counter = int(counter)

    def _new(self):
        raise NotImplementedError

    def _cipher(self):
        cipher = self._new()
        if self.counter:
            cipher.seek(self.counter * self.block_bytes)
        return cipher

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._cipher().encrypt(data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self._cipher().decrypt(data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()


class ChaCha20Cipher(StreamCipher):
    key_sizes = (32,)
    nonce_sizes = (8, 12)

    def _new(self):
        return ChaCha20.new(key=self.key, nonce=self.nonce)


class Salsa20Cipher(StreamCipher):
    key_sizes = (16, 32)
    nonce_sizes = (8,)

    def _new(self):
        return Salsa20.new(key=self.key, nonce=self.nonce)
