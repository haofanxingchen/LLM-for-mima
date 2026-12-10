"""Reference implementation of Ascon v1.2.

Supports the Ascon-128 and Ascon-128a authenticated ciphers and the
Ascon-Hash sponge hash function.  The implementation follows the NIST
LWC final-round specification and its published KAT files.
"""

from __future__ import annotations

MASK64 = (1 << 64) - 1


def _rotr(value: int, amount: int) -> int:
    return ((value >> amount) | (value << (64 - amount))) & MASK64


def _permutation(state: list[int], rounds: int) -> None:
    for round_no in range(12 - rounds, 12):
        state[2] ^= (0xF0 - round_no * 0x10 + round_no) & 0xFF
        x0, x1, x2, x3, x4 = state
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        t0 = (~x0) & x1
        t1 = (~x1) & x2
        t2 = (~x2) & x3
        t3 = (~x3) & x4
        t4 = (~x4) & x0
        x0 ^= t1
        x1 ^= t2
        x2 ^= t3
        x3 ^= t4
        x4 ^= t0
        x1 ^= x0
        x0 ^= x4
        x3 ^= x2
        x2 = ~x2
        x0 &= MASK64
        x1 &= MASK64
        x2 &= MASK64
        x3 &= MASK64
        x4 &= MASK64
        x0 ^= _rotr(x0, 19) ^ _rotr(x0, 28)
        x1 ^= _rotr(x1, 61) ^ _rotr(x1, 39)
        x2 ^= _rotr(x2, 1) ^ _rotr(x2, 6)
        x3 ^= _rotr(x3, 10) ^ _rotr(x3, 17)
        x4 ^= _rotr(x4, 7) ^ _rotr(x4, 41)
        state[:] = [x0 & MASK64, x1 & MASK64, x2 & MASK64, x3 & MASK64, x4 & MASK64]


def _pad(data: bytes, rate: int) -> bytes:
    out = bytearray(data)
    out.append(0x80)
    while len(out) % rate:
        out.append(0)
    return bytes(out)


class AsconAeadCipher:
    key_sizes = (16,)
    nonce_sizes = (16,)
    block_bytes = 64

    def __init__(self, key: bytes, nonce: bytes, variant: str = "Ascon-128", counter: int = 0):
        if variant not in ("Ascon-128", "Ascon-128a"):
            raise ValueError(f"unknown Ascon AEAD variant {variant}")
        if len(key) != 16:
            raise ValueError("Ascon key must be 16 bytes")
        if len(nonce) != 16:
            raise ValueError("Ascon nonce must be 16 bytes")
        if counter:
            raise ValueError("Ascon does not support a counter offset")
        self.variant = variant
        self.rate = 16 if variant == "Ascon-128a" else 8
        self.rounds_data = 8 if variant == "Ascon-128a" else 6
        self.key = int.from_bytes(key, "big")
        self.nonce = nonce

    def _key_words(self) -> tuple[int, int]:
        return (self.key >> 64) & MASK64, self.key & MASK64

    def _initial_state(self) -> list[int]:
        k0, k1 = self._key_words()
        n0 = int.from_bytes(self.nonce[:8], "big")
        n1 = int.from_bytes(self.nonce[8:], "big")
        iv = 0x80800C0800000000 if self.variant == "Ascon-128a" else 0x80400C0600000000
        return [iv, k0, k1, n0, n1]

    def _xor_block(self, state: list[int], block: bytes) -> None:
        for i in range(self.rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "big")

    def _rate_bytes(self, state: list[int]) -> bytes:
        return b"".join(state[i].to_bytes(8, "big") for i in range(self.rate // 8))

    def _set_rate(self, state: list[int], block: bytes) -> None:
        for i in range(self.rate // 8):
            state[i] = int.from_bytes(block[8 * i:8 * i + 8], "big")

    def _process_ad(self, state: list[int], ad: bytes) -> None:
        if ad:
            padded = _pad(ad, self.rate)
            blocks = [padded[i:i + self.rate] for i in range(0, len(padded), self.rate)]
            for index, block in enumerate(blocks):
                self._xor_block(state, block)
                if index != len(blocks) - 1:
                    _permutation(state, self.rounds_data)
        state[4] ^= 1

    def _tag(self, state: list[int]) -> bytes:
        k0, k1 = self._key_words()
        offset = self.rate // 8
        state[offset] ^= k0
        state[offset + 1] ^= k1
        _permutation(state, 12)
        state[3] ^= k0
        state[4] ^= k1
        return state[3].to_bytes(8, "big") + state[4].to_bytes(8, "big")

    def encrypt_bytes(self, data: bytes, ad: bytes = b"") -> bytes:
        state = self._initial_state()
        _permutation(state, 12)
        k0, k1 = self._key_words()
        state[3] ^= k0
        state[4] ^= k1
        self._process_ad(state, ad)
        padded = _pad(data, self.rate)
        blocks = [padded[i:i + self.rate] for i in range(0, len(padded), self.rate)]
        ciphertext = bytearray()
        remaining = len(data)
        for index, block in enumerate(blocks):
            self._xor_block(state, block)
            take = min(self.rate, remaining)
            ciphertext.extend(self._rate_bytes(state)[:take])
            remaining -= take
            if index != len(blocks) - 1:
                _permutation(state, self.rounds_data)
        return bytes(ciphertext) + self._tag(state)

    def decrypt_bytes(self, data: bytes, ad: bytes = b"") -> bytes:
        if len(data) < 16:
            raise ValueError("Ascon ciphertext must include a 16-byte tag")
        ciphertext, tag = data[:-16], data[-16:]
        state = self._initial_state()
        _permutation(state, 12)
        k0, k1 = self._key_words()
        state[3] ^= k0
        state[4] ^= k1
        self._process_ad(state, ad)
        blocks = [ciphertext[i:i + self.rate] for i in range(0, len(ciphertext), self.rate)]
        if not blocks or len(blocks[-1]) == self.rate:
            blocks.append(b"")
        plaintext = bytearray()
        for index, block in enumerate(blocks):
            current = self._rate_bytes(state)
            if len(block) < self.rate:
                pad = bytearray(self.rate)
                pad[len(block)] = 0x80
                full_ct = block + bytes(
                    current[i] ^ pad[i] for i in range(len(block), self.rate)
                )
                plain_block = bytes(a ^ b for a, b in zip(current, full_ct))
                plaintext.extend(plain_block[:len(block)])
                self._set_rate(state, full_ct)
            else:
                plain_block = bytes(a ^ b for a, b in zip(current, block))
                plaintext.extend(plain_block)
                self._set_rate(state, block)
            if index != len(blocks) - 1:
                _permutation(state, self.rounds_data)
        if self._tag(state) != tag:
            raise ValueError("Ascon authentication tag mismatch")
        return bytes(plaintext)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()


class AsconHash:
    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: str = "Ascon-Hash", counter: int = 0):
        if key:
            raise ValueError("Ascon-Hash does not take a key")
        self.rate = 8

    def digest(self, data: bytes) -> bytes:
        state = [0x00400C0000000100, 0, 0, 0, 0]
        _permutation(state, 12)
        padded = _pad(data, self.rate)
        for i in range(0, len(padded), self.rate):
            state[0] ^= int.from_bytes(padded[i:i + self.rate], "big")
            _permutation(state, 12)
        out = bytearray()
        while len(out) < 32:
            out.extend(state[0].to_bytes(8, "big"))
            if len(out) < 32:
                _permutation(state, 12)
        return bytes(out[:32])

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
