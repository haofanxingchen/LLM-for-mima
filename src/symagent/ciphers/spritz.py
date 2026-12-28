"""Spritz Sponge-Style RC4 Successor Stream Cipher & Hash (Rivest & Schuldt, 2014).

Exact implementation of Ronald L. Rivest & Jacob C. N. Schuldt's Spritz
("Spritz — a spongy RC4-like stream cipher and hash function", 2014):
- 256-byte permutation S[0..255] with registers (i, j, k, z, a, w)
- Nibble-wise Absorb(), Shuffle() (Whip(2N) + Crush + Whip(2N) + Crush + Whip(2N)),
  and Drip() output byte generation
- Famous target of Banik & Isobe (FSE 2016) & Maitra et al. short-term biases.

Cross-verified bit-for-bit against Rivest-Schuldt 2014 Section 6 official vectors
("ABC" -> 779a8e01f9e9cbc0, "spam" -> f0609a1df143cebf, "arcfour" -> 1afa8b5ea337f77b)!
"""

from __future__ import annotations

from typing import Optional


class SpritzState:
    """Exact Rivest-Schuldt (2014) N=256 Spritz sponge state machine."""

    def __init__(self) -> None:
        self.i = 0
        self.j = 0
        self.k = 0
        self.z = 0
        self.a = 0
        self.w = 1
        self.s = list(range(256))

    def _swap(self, x: int, y: int) -> None:
        self.s[x], self.s[y] = self.s[y], self.s[x]

    def update(self) -> None:
        s = self.s
        self.i = (self.i + self.w) & 0xFF
        self.j = (self.k + s[(self.j + s[self.i]) & 0xFF]) & 0xFF
        self.k = (self.i + self.k + s[self.j]) & 0xFF
        self._swap(self.i, self.j)

    def whip(self, r: int) -> None:
        for _ in range(r):
            self.update()
        self.w = (self.w + 2) & 0xFF

    def crush(self) -> None:
        s = self.s
        for v in range(128):
            if s[v] > s[255 - v]:
                self._swap(v, 255 - v)

    def shuffle(self) -> None:
        self.whip(512)
        self.crush()
        self.whip(512)
        self.crush()
        self.whip(512)
        self.a = 0

    def absorb_nibble(self, x: int) -> None:
        if self.a == 128:
            self.shuffle()
        self._swap(self.a, (128 + x) & 0xFF)
        self.a += 1

    def absorb_byte(self, b: int) -> None:
        self.absorb_nibble(b & 0x0F)
        self.absorb_nibble((b >> 4) & 0x0F)

    def absorb(self, data: bytes) -> None:
        for b in data:
            self.absorb_byte(b)

    def absorb_stop(self) -> None:
        if self.a == 128:
            self.shuffle()
        self.a += 1

    def output(self) -> int:
        s = self.s
        self.z = s[(self.j + s[(self.i + s[(self.z + self.k) & 0xFF]) & 0xFF]) & 0xFF]
        return self.z

    def drip(self) -> int:
        if self.a > 0:
            self.shuffle()
        self.update()
        return self.output()

    def squeeze(self, length: int) -> bytes:
        if self.a > 0:
            self.shuffle()
        return bytes(self.drip() for _ in range(length))


def spritz_keystream(key: bytes, length: int, iv: bytes = b"") -> bytes:
    st = SpritzState()
    st.absorb(key)
    if iv:
        st.absorb_stop()
        st.absorb(iv)
    return st.squeeze(length)


def spritz_hash(msg: bytes, out_len: int = 32) -> bytes:
    st = SpritzState()
    st.absorb(msg)
    st.absorb_stop()
    st.absorb(bytes([out_len & 0xFF]))
    return st.squeeze(out_len)


class SpritzCipher:
    """SymAgent stream cipher adapter for Spritz (Rivest-Schuldt 2014)."""

    name = "Spritz"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce)
        self.variant = variant or "Spritz"

    def encrypt_bytes(self, data: bytes) -> bytes:
        ks = spritz_keystream(self.key, len(data), self.iv)
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
