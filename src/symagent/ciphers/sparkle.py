"""Sparkle384 permutation & Esch256 hash (NIST LWC Finalist, Beierle et al.).

ARX sponge construction built from the 64-bit Alzette ARX-box and a
Feistel linear diffusion layer L_6 across 6 branches (384-bit state).
"""

from __future__ import annotations

import struct
from typing import List, Optional

MASK32 = 0xFFFFFFFF

RCON = (
    0xB7E15162, 0xBF715880, 0x38B4DA56, 0x324E7738,
    0xBB1185EB, 0x4F7C7B57, 0xCFBFA1C8, 0xC2B3293D,
)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _alzette(x: int, y: int, c: int) -> tuple[int, int]:
    x = (x + _rotr32(y, 31)) & MASK32; y ^= _rotr32(x, 24); x ^= c
    x = (x + _rotr32(y, 17)) & MASK32; y ^= _rotr32(x, 17); x ^= c
    x = (x + y) & MASK32;              y ^= _rotr32(x, 31); x ^= c
    x = (x + _rotr32(y, 24)) & MASK32; y ^= _rotr32(x, 16); x ^= c
    return x, y


def _ell(x: int) -> int:
    return _rotr32(x ^ ((x << 16) & MASK32), 16)


def sparkle_perm(state: List[int], steps: int = 11) -> List[int]:
    """Apply Sparkle permutation (nb = len(state)//2 branches; 6 for Sparkle384)."""
    s = [w & MASK32 for w in state]
    nb = len(s) // 2
    hb = nb // 2
    for step in range(steps):
        # Add round constant
        s[1] ^= RCON[step % 8]
        s[3] ^= step
        # ARX-box layer
        for j in range(nb):
            s[2 * j], s[2 * j + 1] = _alzette(s[2 * j], s[2 * j + 1], RCON[j])
        # Linear layer L_nb (Feistel swap + branch rotation)
        tx = 0
        ty = 0
        for j in range(hb):
            tx ^= s[2 * j]
            ty ^= s[2 * j + 1]
        tx = _ell(tx)
        ty = _ell(ty)
        # Update right half (XOR left + Feistel output), rotate right left by 1, then swap halves
        new_l = [(s[2 * (hb + j)] ^ s[2 * j] ^ ty, s[2 * (hb + j) + 1] ^ s[2 * j + 1] ^ tx) for j in range(hb)]
        old_l = [(s[2 * j], s[2 * j + 1]) for j in range(hb)]
        for j in range(hb):
            rx, ry = new_l[(j + 1) % hb]
            lx, ly = old_l[j]
            s[2 * j] = rx
            s[2 * j + 1] = ry
            s[2 * (hb + j)] = lx
            s[2 * (hb + j) + 1] = ly
    return s


def esch256_digest(data: bytes) -> bytes:
    """Compute Esch256 (256-bit hash using Sparkle384_7 / Sparkle384_11)."""
    state = [0] * 12  # 384 bits = 12 x 32-bit words
    rate = 16  # 128-bit rate (4 words)
    # Split into 16-byte blocks
    n = len(data)
    if n == 0:
        blocks = [(b"", True)]
    else:
        full_count = (n - 1) // rate
        blocks = [(data[i * rate : (i + 1) * rate], False) for i in range(full_count)]
        blocks.append((data[full_count * rate :], True))

    for blk, is_last in blocks:
        if is_last:
            if len(blk) < rate:
                const = 1 << 24
                padded = blk + b"\x80" + b"\x00" * (rate - len(blk) - 1)
            else:
                const = 2 << 24
                padded = blk
            state[5] ^= const
            steps = 11
        else:
            padded = blk
            steps = 7
        m = list(struct.unpack("<4I", padded))
        # Feistel injection M_3 into first 6 words (rate + inner branch)
        tx = _ell(m[0] ^ m[2])
        ty = _ell(m[1] ^ m[3])
        state[0] ^= m[0] ^ ty
        state[1] ^= m[1] ^ tx
        state[2] ^= m[2] ^ ty
        state[3] ^= m[3] ^ tx
        state[4] ^= ty
        state[5] ^= tx
        state = sparkle_perm(state, steps)

    # Squeeze 256 bits (2 x 128-bit blocks)
    out = bytearray(struct.pack("<4I", *state[:4]))
    state = sparkle_perm(state, 7)
    out.extend(struct.pack("<4I", *state[:4]))
    return bytes(out)


def esch384_digest(data: bytes) -> bytes:
    """Compute Esch384 (384-bit hash using Sparkle512_8 / Sparkle512_12)."""
    state = [0] * 16  # 512 bits = 16 x 32-bit words
    rate = 16  # 128-bit rate (4 words)
    n = len(data)
    if n == 0:
        blocks = [(b"", True)]
    else:
        full_count = (n - 1) // rate
        blocks = [(data[i * rate : (i + 1) * rate], False) for i in range(full_count)]
        blocks.append((data[full_count * rate :], True))

    for blk, is_last in blocks:
        if is_last:
            if len(blk) < rate:
                const = 1 << 24
                padded = blk + b"\x80" + b"\x00" * (rate - len(blk) - 1)
            else:
                const = 2 << 24
                padded = blk
            state[7] ^= const
            steps = 12
        else:
            padded = blk
            steps = 8
        m = list(struct.unpack("<4I", padded))
        # Feistel injection M_4 into first 8 words (rate + 2 inner branches)
        tx = _ell(m[0] ^ m[2])
        ty = _ell(m[1] ^ m[3])
        state[0] ^= m[0] ^ ty
        state[1] ^= m[1] ^ tx
        state[2] ^= m[2] ^ ty
        state[3] ^= m[3] ^ tx
        state[4] ^= ty
        state[5] ^= tx
        state[6] ^= ty
        state[7] ^= tx
        state = sparkle_perm(state, steps)

    # Squeeze 384 bits (3 x 128-bit blocks)
    out = bytearray(struct.pack("<4I", *state[:4]))
    for _ in range(2):
        state = sparkle_perm(state, 8)
        out.extend(struct.pack("<4I", *state[:4]))
    return bytes(out)


def _feistel_swap128(w: List[int]) -> List[int]:
    return [w[2], w[3], w[0] ^ w[2], w[1] ^ w[3]]


def _pad128(blk: bytes) -> bytes:
    if len(blk) == 16:
        return blk
    return blk + b"\x80" + b"\x00" * (15 - len(blk))


class Schwaemm128128Cipher:
    """Schwaemm128-128 AEAD (Sparkle256, 7 slim / 10 big steps, 128-bit tag)."""

    def __init__(
        self,
        key: bytes,
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        if len(key) != 16:
            raise ValueError("Schwaemm128-128 requires a 16-byte key")
        self.key = key
        self.nonce = nonce if len(nonce) == 16 else (nonce + b"\x00" * 16)[:16]
        self.variant = variant or "Schwaemm128-128"
        self._kw = list(struct.unpack("<4I", self.key))
        self._nw = list(struct.unpack("<4I", self.nonce))

    def _init_state(self, ad: bytes) -> List[int]:
        state = sparkle_perm(self._nw + self._kw, 10)
        if ad:
            rate = 16
            full = (len(ad) - 1) // rate
            blocks = [(ad[i * rate : (i + 1) * rate], False) for i in range(full)]
            blocks.append((ad[full * rate :], True))
            for blk, is_last in blocks:
                if is_last:
                    state[7] ^= (0x04 << 24) if len(blk) < rate else (0x05 << 24)
                    steps = 10
                else:
                    steps = 7
                aw = list(struct.unpack("<4I", _pad128(blk)))
                fs = _feistel_swap128(state[:4])
                for i in range(4):
                    state[i] = fs[i] ^ aw[i] ^ state[4 + i]
                state = sparkle_perm(state, steps)
        return state

    def seal(self, plaintext: bytes, ad: bytes = b"") -> tuple[bytes, bytes]:
        state = self._init_state(ad)
        ct = bytearray()
        if plaintext:
            rate = 16
            full = (len(plaintext) - 1) // rate
            blocks = [(plaintext[i * rate : (i + 1) * rate], False) for i in range(full)]
            blocks.append((plaintext[full * rate :], True))
            for blk, is_last in blocks:
                if is_last:
                    state[7] ^= (0x06 << 24) if len(blk) < rate else (0x07 << 24)
                    steps = 10
                else:
                    steps = 7
                state_bytes = struct.pack("<4I", *state[:4])
                c_blk = bytes(b ^ s for b, s in zip(blk, state_bytes))
                ct.extend(c_blk)
                mw = list(struct.unpack("<4I", _pad128(blk)))
                fs = _feistel_swap128(state[:4])
                for i in range(4):
                    state[i] = fs[i] ^ mw[i] ^ state[4 + i]
                state = sparkle_perm(state, steps)
        tag = struct.pack("<4I", *[state[4 + i] ^ self._kw[i] for i in range(4)])
        return bytes(ct), tag

    def open(self, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        state = self._init_state(ad)
        pt = bytearray()
        if ciphertext:
            rate = 16
            full = (len(ciphertext) - 1) // rate
            blocks = [(ciphertext[i * rate : (i + 1) * rate], False) for i in range(full)]
            blocks.append((ciphertext[full * rate :], True))
            for blk, is_last in blocks:
                if is_last:
                    state[7] ^= (0x06 << 24) if len(blk) < rate else (0x07 << 24)
                    steps = 10
                else:
                    steps = 7
                state_bytes = struct.pack("<4I", *state[:4])
                m_blk = bytes(b ^ s for b, s in zip(blk, state_bytes))
                pt.extend(m_blk)
                mw = list(struct.unpack("<4I", _pad128(m_blk)))
                fs = _feistel_swap128(state[:4])
                for i in range(4):
                    state[i] = fs[i] ^ mw[i] ^ state[4 + i]
                state = sparkle_perm(state, steps)
        expected = struct.pack("<4I", *[state[4 + i] ^ self._kw[i] for i in range(4)])
        if expected != tag:
            raise ValueError("Schwaemm128-128 authentication tag mismatch")
        return bytes(pt)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        if len(raw) < 16:
            raise ValueError("Schwaemm128-128 ciphertext too short for 16-byte tag")
        return self.open(raw[:-16], raw[-16:]).hex()


class SparkleHash:
    """Esch256 / Esch384 hash wrapper compatible with SymAgent KAT verifier."""

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        self.variant = variant or "Esch256"

    def digest(self, data: bytes) -> bytes:
        if "384" in self.variant:
            return esch384_digest(data)
        return esch256_digest(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
