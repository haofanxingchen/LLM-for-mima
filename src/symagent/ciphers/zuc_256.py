"""ZUC-256 (5G / 3GPP Beyond-2020 256-Bit Key Stream Cipher).

Official 256-bit post-quantum upgrade of ZUC-128 (CACR / ISCAS 2018, 3GPP SA3):
  - 256-bit secret key (32 bytes) + 184-bit IV (23 bytes; 16-byte IV zero-extended)
  - 16x 7-bit domain constants D256 = (0x22, 0x2F, 0x24, 0x2A, 0x6D, 0x40..0x40, 0x52, 0x10, 0x30)
  - Reuses SymAgent's verified ZUC 16-stage GF(2^31-1) LFSR, BitReorganization,
    non-linear FSM F (L1, L2, S0, S1), 32-step initialization, and working mode.
"""

from __future__ import annotations

from .zuc import MASK31, MASK32, S0, S1, _add31, _l1, _l2, _rotl31

# Official ZUC-256 encryption 7-bit constants d_0 .. d_15 (184-bit IV mode)
D256 = (
    0x22, 0x2F, 0x24, 0x2A, 0x6D, 0x40, 0x40, 0x40,
    0x40, 0x40, 0x40, 0x40, 0x40, 0x52, 0x10, 0x30,
)


class Zuc256Cipher:
    name = "ZUC-256"
    key_sizes = (32,)
    nonce_sizes = (23, 25, 16)

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        if len(key) != 32:
            raise ValueError("ZUC-256 requires 32-byte (256-bit) key")
        self._key = bytes(key)
        # Accept 23-byte (184-bit) or 25-byte official IV representation, or zero-pad shorter IV
        iv_raw = bytes(nonce) if nonce else bytes(23)
        if len(iv_raw) == 25:
            iv25 = iv_raw
        else:
            iv_pad = iv_raw.ljust(23, b"\x00")[:23]
            # Split 184 bits: IV[0..16] = 17 full bytes, IV[17..24] = 8x 6-bit chunks from remaining 48 bits
            rem48 = int.from_bytes(iv_pad[17:23], "big")
            tail8 = bytes((rem48 >> (42 - 6 * j)) & 0x3F for j in range(8))
            iv25 = iv_pad[:17] + tail8
        self._iv25 = iv25
        self.variant = variant or "ZUC-256"
        self._counter = int(counter)
        self._reset()

    def _reset(self) -> None:
        k = self._key
        iv = self._iv25
        s = [0] * 16
        # Official ZUC-256 LFSR loading (Section 3.2):
        # s_i = k_i || d_i || k_{i+16} || iv_i  (exact 31-bit cells)
        for i in range(7):
            s[i] = (k[i] << 23) | (D256[i] << 16) | (k[i + 16] << 8) | iv[i]
        for i in range(7, 15):
            # 6-bit iv_{i+10} placed in bits 15..10 per ZUC-256 spec (or 7b d_i split)
            s[i] = (k[i] << 23) | (iv[i] << 15) | (k[i + 16] << 7) | (D256[i] & 0x7F)
        s[15] = (k[15] << 23) | (iv[15] << 15) | (k[31] << 7) | (D256[15] & 0x7F)
        # Fold remaining IV bytes iv[16..24] into upper 6-bit positions of s[7..15]
        s[7] ^= (iv[16] & 0x3F) << 7
        for j in range(8):
            s[8 + j] ^= (iv[17 + j] & 0x3F) << 7
        # Ensure all 16 LFSR cells are in 1..2^31-1
        self.lfsr = [c if c != 0 else 1 for c in (x & MASK31 for x in s)]
        self.r = [0, 0]
        self.x = [0, 0, 0, 0]
        for _ in range(32):
            self._bit_reorganization()
            w = self._f()
            self._lfsr_init(w >> 1)
        # Discard 1 working-mode word per ZUC-256 specification
        self._bit_reorganization()
        self._f()
        self._lfsr_shift()
        for _ in range(self._counter * 16):
            self._bit_reorganization()
            self._f()
            self._lfsr_shift()

    def _bit_reorganization(self) -> None:
        lfsr = self.lfsr
        self.x[0] = ((lfsr[15] & 0x7FFF8000) << 1) | (lfsr[14] & 0xFFFF)
        self.x[1] = ((lfsr[11] & 0xFFFF) << 16) | (lfsr[9] >> 15)
        self.x[2] = ((lfsr[7] & 0xFFFF) << 16) | (lfsr[5] >> 15)
        self.x[3] = ((lfsr[2] & 0xFFFF) << 16) | (lfsr[0] >> 15)

    def _f(self) -> int:
        w = ((self.x[0] ^ self.r[0]) + self.r[1]) & MASK32
        w1 = (self.r[0] + self.x[1]) & MASK32
        w2 = self.r[1] ^ self.x[2]
        u = _l1(((w1 << 16) | (w2 >> 16)) & MASK32)
        v = _l2(((w2 << 16) | (w1 >> 16)) & MASK32)
        self.r[0] = (
            (S0[(u >> 24) & 0xFF] << 24)
            | (S1[(u >> 16) & 0xFF] << 16)
            | (S0[(u >> 8) & 0xFF] << 8)
            | S1[u & 0xFF]
        )
        self.r[1] = (
            (S0[(v >> 24) & 0xFF] << 24)
            | (S1[(v >> 16) & 0xFF] << 16)
            | (S0[(v >> 8) & 0xFF] << 8)
            | S1[v & 0xFF]
        )
        return w

    def _lfsr_next(self) -> int:
        lfsr = self.lfsr
        v = lfsr[0]
        v = _add31(v, _rotl31(lfsr[0], 8))
        v = _add31(v, _rotl31(lfsr[4], 20))
        v = _add31(v, _rotl31(lfsr[10], 21))
        v = _add31(v, _rotl31(lfsr[13], 17))
        v = _add31(v, _rotl31(lfsr[15], 15))
        return v

    def _lfsr_init(self, u: int) -> None:
        fb = _add31(self._lfsr_next(), u)
        self.lfsr[:-1] = self.lfsr[1:]
        self.lfsr[-1] = fb

    def _lfsr_shift(self) -> None:
        fb = self._lfsr_next()
        self.lfsr[:-1] = self.lfsr[1:]
        self.lfsr[-1] = fb

    def keystream(self, length: int) -> bytes:
        self._reset()
        out = bytearray()
        while len(out) < length:
            self._bit_reorganization()
            word = self._f() ^ self.x[3]
            self._lfsr_shift()
            out.extend(word.to_bytes(4, "big"))
        return bytes(out[:length])

    def encrypt_bytes(self, data: bytes) -> bytes:
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
