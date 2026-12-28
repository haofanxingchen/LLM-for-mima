"""Spongent lightweight sponge hash & permutation family (Bogdanov et al., CHES 2011).

Implements exact Spongent-pi[88] (45 rounds, 6-bit LFSR init 0x05) for
Spongent-88/80/8 and Spongent-pi[160] (80 rounds, 7-bit LFSR init 0x75) for
Spongent-160/160/16 and Elephant-160 v2 (Dumbo, NIST LWC Finalist).
"""
from __future__ import annotations

from typing import List, Optional

SBOX = (0xE, 0xD, 0xB, 0x0, 0x2, 0x1, 0x4, 0xF, 0x7, 0xA, 0x8, 0x5, 0x9, 0xC, 0x3, 0x6)


def _reverse_bits(val: int, width: int) -> int:
    out = 0
    for i in range(width):
        if (val >> i) & 1:
            out |= 1 << (width - 1 - i)
    return out


def spongent_p_layer_map(bits: int) -> tuple[int, ...]:
    """Return forward bit mapping P_b(j) for Spongent-pi[b]."""
    out = []
    for j in range(bits - 1):
        out.append((j * (bits // 4)) % (bits - 1))
    out.append(bits - 1)
    return tuple(out)


_P88 = spongent_p_layer_map(88)
_P160 = spongent_p_layer_map(160)


def _lfsr_step(counter: int, width: int) -> int:
    if width == 6:
        # x^6 + x^5 + 1
        fb = ((counter >> 5) ^ (counter >> 4)) & 1
        return ((counter << 1) | fb) & 0x3F
    # width == 7: x^7 + x^6 + 1
    fb = ((counter >> 6) ^ (counter >> 5)) & 1
    return ((counter << 1) | fb) & 0x7F


def spongent_permutation(state: bytearray, *, bits: int = 160, rounds: int = 80,
                         lfsr_width: int = 7, lfsr_init: int = 0x75) -> bytearray:
    """Apply Spongent-pi[b] in-place on little-endian byte array ``state`` (len = bits // 8)."""
    nbytes = bits // 8
    pmap = _P88 if bits == 88 else (_P160 if bits == 160 else spongent_p_layer_map(bits))
    cnt = lfsr_init
    s = bytearray(state)
    for _ in range(rounds):
        # 1. lCounter XORed into LSB byte; reversed lCounter XORed into MSB byte
        s[0] ^= cnt & 0xFF
        rcnt = _reverse_bits(cnt, lfsr_width)
        s[nbytes - 1] ^= (rcnt << (8 - lfsr_width)) & 0xFF
        cnt = _lfsr_step(cnt, lfsr_width)
        # 2. sBoxLayer (4-bit S-box on every nibble)
        for i in range(nbytes):
            b = s[i]
            s[i] = SBOX[b & 0xF] | (SBOX[b >> 4] << 4)
        # 3. pLayer (exact bit permutation P_b)
        nxt = bytearray(nbytes)
        for j in range(bits):
            if (s[j >> 3] >> (j & 7)) & 1:
                dst = pmap[j]
                nxt[dst >> 3] |= 1 << (dst & 7)
        s = nxt
    return s


def spongent_pi160(state: bytes) -> bytes:
    """Spongent-pi[160] permutation (80 rounds, 7-bit LFSR init 0x75) used in Elephant-160 v2."""
    if len(state) != 20:
        raise ValueError("Spongent-pi[160] state must be 20 bytes")
    return bytes(spongent_permutation(bytearray(state), bits=160, rounds=80, lfsr_width=7, lfsr_init=0x75))


class SpongentHash:
    """Spongent-88/80/8 and Spongent-160/160/16 lightweight sponge hash functions."""

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        v = (variant or "Spongent-88/80/8").upper()
        if "160" in v:
            self.variant = "Spongent-160/160/16"
            self.bits = 160
            self.rate_bytes = 2
            self.digest_bytes = 20
            self.rounds = 80
            self.lfsr_width = 7
            self.lfsr_init = 0x75
        else:
            self.variant = "Spongent-88/80/8"
            self.bits = 88
            self.rate_bytes = 1
            self.digest_bytes = 11
            self.rounds = 45
            self.lfsr_width = 6
            self.lfsr_init = 0x05

    def digest(self, data: bytes) -> bytes:
        nbytes = self.bits // 8
        state = bytearray(nbytes)
        padded = bytearray(data)
        padded.append(0x80)
        while len(padded) % self.rate_bytes != 0:
            padded.append(0x00)
        # Absorbing phase
        for off in range(0, len(padded), self.rate_bytes):
            for i in range(self.rate_bytes):
                state[i] ^= padded[off + i]
            state = spongent_permutation(
                state, bits=self.bits, rounds=self.rounds,
                lfsr_width=self.lfsr_width, lfsr_init=self.lfsr_init,
            )
        # Squeezing phase
        out = bytearray()
        while len(out) < self.digest_bytes:
            out.extend(state[: self.rate_bytes])
            if len(out) < self.digest_bytes:
                state = spongent_permutation(
                    state, bits=self.bits, rounds=self.rounds,
                    lfsr_width=self.lfsr_width, lfsr_init=self.lfsr_init,
                )
        return bytes(out[: self.digest_bytes])

    def digest_hex(self, plaintext_hex: str) -> str:
        return self.digest(bytes.fromhex(plaintext_hex)).hex()
