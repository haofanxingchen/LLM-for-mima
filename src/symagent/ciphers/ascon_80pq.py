"""Reference implementation of Ascon-80pq (Ascon v1.2 160-bit Post-Quantum Key AEAD).

Follows Dobraunig, Eichlseder, Mendel & Schläffer (J. Cryptol. 2021 / Ascon v1.2):
160-bit key (20 bytes), 128-bit nonce (16 bytes), 128-bit tag, 64-bit rate,
a=12 initialization/finalization rounds, b=6 data rounds, official IV 0xA0400C06.
"""
from __future__ import annotations

from typing import Optional, Tuple

from .ascon import MASK64, _pad, _permutation


class Ascon80pqCipher:
    """Ascon-80pq v1.2 post-quantum 160-bit key AEAD cipher."""

    key_sizes = (20,)
    nonce_sizes = (16,)
    block_bytes = 8
    tag_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = bytes(16), variant: Optional[str] = None, counter: int = 0):
        if len(key) != 20:
            raise ValueError("Ascon-80pq requires a 20-byte (160-bit) key")
        if len(nonce) != 16:
            raise ValueError("Ascon-80pq requires a 16-byte (128-bit) nonce")
        if counter:
            raise ValueError("Ascon-80pq does not support counter offsets")
        self.key = bytes(key)
        self.nonce = bytes(nonce)
        self.variant = variant or "Ascon-80pq"
        self.rate = 8
        self.rounds_data = 6

    def _key_parts(self) -> Tuple[int, int, int]:
        k0 = int.from_bytes(self.key[0:4], "big")
        k1 = int.from_bytes(self.key[4:12], "big")
        k2 = int.from_bytes(self.key[12:20], "big")
        return k0, k1, k2

    def _init_state(self, ad: bytes) -> list[int]:
        k0, k1, k2 = self._key_parts()
        n0 = int.from_bytes(self.nonce[0:8], "big")
        n1 = int.from_bytes(self.nonce[8:16], "big")
        # Official Ascon-80pq IV: k=160 (0xA0), r=64 (0x40), a=12 (0x0C), b=6 (0x06) || K0 (32 bits)
        iv = (0xA0400C06 << 32) | k0
        state = [iv & MASK64, k1, k2, n0, n1]
        _permutation(state, 12)
        state[2] ^= k0
        state[3] ^= k1
        state[4] ^= k2
        if ad:
            padded = _pad(ad, self.rate)
            for i in range(0, len(padded), self.rate):
                state[0] ^= int.from_bytes(padded[i : i + 8], "big")
                _permutation(state, self.rounds_data)
        state[4] ^= 1
        return state

    def _finalize(self, state: list[int]) -> bytes:
        k0, k1, k2 = self._key_parts()
        # Finalization injects K0||K1||K2 aligned after 64-bit rate word x0
        # x1 ^= (k0 << 32) | (k1 >> 32); x2 ^= ((k1 & 0xFFFFFFFF) << 32) | (k2 >> 32); x3 ^= (k2 & 0xFFFFFFFF) << 32
        state[1] ^= ((k0 << 32) | (k1 >> 32)) & MASK64
        state[2] ^= (((k1 & 0xFFFFFFFF) << 32) | (k2 >> 32)) & MASK64
        state[3] ^= ((k2 & 0xFFFFFFFF) << 32) & MASK64
        _permutation(state, 12)
        state[3] ^= k1
        state[4] ^= k2
        return state[3].to_bytes(8, "big") + state[4].to_bytes(8, "big")

    def seal(self, plaintext: bytes, ad: bytes = b"") -> Tuple[bytes, bytes]:
        state = self._init_state(ad)
        ct = bytearray()
        n_full = (len(plaintext) // 8) * 8
        for i in range(0, n_full, 8):
            state[0] ^= int.from_bytes(plaintext[i : i + 8], "big")
            ct.extend(state[0].to_bytes(8, "big"))
            _permutation(state, self.rounds_data)
        rem = plaintext[n_full:]
        if rem:
            rem_padded = rem + b"\x80" + bytes(7 - len(rem))
            state[0] ^= int.from_bytes(rem_padded, "big")
            ct.extend(state[0].to_bytes(8, "big")[: len(rem)])
        else:
            state[0] ^= 0x80 << 56
        tag = self._finalize(state)
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        state = self._init_state(ad)
        pt = bytearray()
        n_full = (len(ciphertext) // 8) * 8
        for i in range(0, n_full, 8):
            c_word = int.from_bytes(ciphertext[i : i + 8], "big")
            pt.extend((state[0] ^ c_word).to_bytes(8, "big"))
            state[0] = c_word
            _permutation(state, self.rounds_data)
        rem = ciphertext[n_full:]
        if rem:
            s_bytes = state[0].to_bytes(8, "big")
            p_rem = bytes(a ^ b for a, b in zip(rem, s_bytes[: len(rem)]))
            pt.extend(p_rem)
            p_padded = p_rem + b"\x80" + bytes(7 - len(rem))
            state[0] ^= int.from_bytes(p_padded, "big")
        else:
            state[0] ^= 0x80 << 56
        expected = self._finalize(state)
        if expected != tag:
            raise ValueError("Ascon-80pq authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Ascon-80pq ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()


__all__ = ["Ascon80pqCipher"]
