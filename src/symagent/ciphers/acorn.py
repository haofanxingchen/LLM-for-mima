"""Reference implementation of ACORN-128 v3 (Hongjun Wu, CAESAR Lightweight Portfolio).

ACORN-128 v3 is a 128-bit key, 128-bit nonce, 128-bit tag authenticated stream cipher
built from 6 concatenated LFSRs (293-bit state) with quadratic majority/choice filtering.
"""
from __future__ import annotations

from typing import Optional, Tuple


def _maj(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)


def _ch(x: int, y: int, z: int) -> int:
    return (x & y) ^ ((x ^ 1) & z)


def _ksg128(s: list[int]) -> int:
    return s[12] ^ s[154] ^ _maj(s[235], s[61], s[193]) ^ _ch(s[230], s[111], s[66])


def _fbk128(s: list[int], ca: int, cb: int) -> int:
    ks = _ksg128(s)
    return (
        s[0]
        ^ (s[107] ^ 1)
        ^ _maj(s[244], s[23], s[160])
        ^ (ca & s[196])
        ^ (cb & ks)
    )


def _state_update(s: list[int], m: int, ca: int, cb: int) -> None:
    s[289] ^= s[235] ^ s[230]
    s[230] ^= s[196] ^ s[193]
    s[193] ^= s[160] ^ s[154]
    s[154] ^= s[111] ^ s[107]
    s[107] ^= s[66] ^ s[61]
    s[61] ^= s[23] ^ s[0]
    f = _fbk128(s, ca, cb)
    del s[0]
    s.append(f ^ m)


def _bytes_to_bits_lsb(data: bytes) -> list[int]:
    bits = []
    for b in data:
        for i in range(8):
            bits.append((b >> i) & 1)
    return bits


def _bits_lsb_to_bytes(bits: list[int]) -> bytes:
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


class Acorn128Cipher:
    """ACORN-128 v3 AEAD cipher (CAESAR Lightweight Portfolio)."""

    key_sizes = (16,)
    nonce_sizes = (16,)
    block_bytes = 16
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes, variant: Optional[str] = None, counter: int = 0):
        if len(key) != 16:
            raise ValueError("ACORN-128 key must be 16 bytes")
        if len(nonce) != 16:
            raise ValueError("ACORN-128 nonce must be 16 bytes")
        self.key = key
        self.nonce = nonce
        self.variant = variant or "ACORN-128v3"

    def _init_state(self) -> list[int]:
        s = [0] * 293
        kbits = _bytes_to_bits_lsb(self.key)
        nbits = _bytes_to_bits_lsb(self.nonce)
        for i in range(128):
            _state_update(s, kbits[i], 1, 1)
        for i in range(128):
            _state_update(s, nbits[i], 1, 1)
        _state_update(s, kbits[0] ^ 1, 1, 1)
        for i in range(257, 1792):
            _state_update(s, kbits[i & 127], 1, 1)
        return s

    def _process_ad(self, s: list[int], aad: bytes) -> None:
        for bit in _bytes_to_bits_lsb(aad):
            _state_update(s, bit, 1, 1)
        for i in range(256):
            m = 1 if i == 0 else 0
            ca = 1 if i < 128 else 0
            _state_update(s, m, ca, 1)

    def _finalize(self, s: list[int]) -> bytes:
        tbits = []
        for i in range(768):
            ks = _ksg128(s)
            if i >= 640:
                tbits.append(ks)
            _state_update(s, 0, 1, 1)
        return _bits_lsb_to_bytes(tbits)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        s = self._init_state()
        self._process_ad(s, aad)
        cbits = []
        for pbit in _bytes_to_bits_lsb(plaintext):
            ks = _ksg128(s)
            cbits.append(pbit ^ ks)
            _state_update(s, pbit, 1, 0)
        for i in range(256):
            m = 1 if i == 0 else 0
            ca = 1 if i < 128 else 0
            _state_update(s, m, ca, 0)
        tag = self._finalize(s)
        return _bits_lsb_to_bytes(cbits), tag

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        s = self._init_state()
        self._process_ad(s, aad)
        pbits = []
        for cbit in _bytes_to_bits_lsb(ciphertext):
            ks = _ksg128(s)
            pbit = cbit ^ ks
            pbits.append(pbit)
            _state_update(s, pbit, 1, 0)
        for i in range(256):
            m = 1 if i == 0 else 0
            ca = 1 if i < 128 else 0
            _state_update(s, m, ca, 0)
        expected = self._finalize(s)
        if expected != tag:
            raise ValueError("ACORN-128v3 authentication tag mismatch")
        return _bits_lsb_to_bytes(pbits)

    def encrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        ct, tag = self.seal(data, aad)
        return ct + tag

    def decrypt_bytes(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < 16:
            raise ValueError("ACORN-128v3 ciphertext+tag must be at least 16 bytes")
        return self.open(data[:-16], data[-16:], aad)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
