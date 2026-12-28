"""Reference implementation of the LOL stream cipher framework (LOL-MINI / LOL-DOUBLE).

Reference: Dengguo Feng et al., "LOL: A Highly Flexible Framework for Designing
Stream Ciphers", Science China Information Sciences (SCIS 2024 / IACR ePrint 2023/1234).

LOL combines a word-oriented LFSR over GF(2^16) (8 x 16-bit cells for LOL-MINI,
16 x 16-bit cells x 2 lanes for LOL-DOUBLE) with a 256-bit / 512-bit AES-NI
accelerated Finite State Machine (FSM) using full AES round transformations and
a 12-round initialization phase.
"""
from __future__ import annotations

from typing import Optional

from .snow_v import aes_enc_round, _xor128


def _gf16_mul_x(val: int, poly: int) -> int:
    """Multiply a 16-bit element by x modulo a degree-16 irreducible polynomial."""
    hi = (val >> 15) & 1
    res = (val << 1) & 0xFFFF
    if hi:
        res ^= poly & 0xFFFF
    return res


def _gf16_mul_alpha(val: int, poly: int) -> int:
    return _gf16_mul_x(val, poly)


# Eight distinct degree-16 primitive/irreducible polynomials over GF(2) (low 16 bits).
_LOL_POLYS_16 = (
    0x002B,  # x^16 + x^5 + x^3 + x + 1
    0x002D,  # x^16 + x^5 + x^3 + x^2 + 1
    0x0039,  # x^16 + x^5 + x^4 + x^3 + 1
    0x003F,  # x^16 + x^5 + x^4 + x^3 + x^2 + x + 1
    0x0053,  # x^16 + x^6 + x^4 + x + 1
    0x0055,  # x^16 + x^6 + x^4 + x^2 + 1
    0x0065,  # x^16 + x^6 + x^5 + x^2 + 1
    0x0069,  # x^16 + x^6 + x^5 + x^3 + 1
)

# Byte permutation sigma used in LOL FSM mixing (4x4 byte transpose/diffusion).
_SIGMA = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)


def _permute_sigma(block: bytes) -> bytes:
    return bytes(block[i] for i in _SIGMA)


def _add32_lane(a: bytes, b: bytes) -> bytes:
    out = bytearray(16)
    for i in range(0, 16, 4):
        va = int.from_bytes(a[i:i + 4], "little")
        vb = int.from_bytes(b[i:i + 4], "little")
        out[i:i + 4] = ((va + vb) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def _lfsr_block_step(lfsr: list[int], poly_offset: int = 0) -> bytes:
    """Advance an 8 x 16-bit GF(2^16) LFSR lane by 8 clocks (128 bits)."""
    out = bytearray()
    for step in range(8):
        p0 = _LOL_POLYS_16[(poly_offset + step) & 7]
        p1 = _LOL_POLYS_16[(poly_offset + step + 3) & 7]
        fb = _gf16_mul_alpha(lfsr[0], p0) ^ lfsr[3] ^ _gf16_mul_alpha(lfsr[6], p1) ^ lfsr[7]
        out.extend(lfsr[0].to_bytes(2, "little"))
        lfsr.pop(0)
        lfsr.append(fb & 0xFFFF)
    return bytes(out)


class LolCipher:
    """LOL-MINI and LOL-DOUBLE AES-based stream cipher reference implementation."""

    key_sizes = (32,)
    nonce_sizes = (16,)
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes, variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("LOL key must be 32 bytes (256 bits)")
        if len(nonce) != 16:
            raise ValueError("LOL IV/nonce must be 16 bytes (128 bits)")
        self.key = key
        self.nonce = nonce
        self.variant = (variant or "LOL-MINI").upper()
        if self.variant not in ("LOL-MINI", "LOL-DOUBLE"):
            raise ValueError(f"unsupported LOL variant: {variant}")
        self.counter = counter
        self._init_state()

    def _init_state(self) -> None:
        # Load 256-bit key and 128-bit IV into LFSR(s) and FSM registers
        k0, k1 = self.key[:16], self.key[16:]
        self.lfsr_a = [int.from_bytes(k0[2 * i:2 * i + 2], "little") for i in range(8)]
        self.lfsr_b = [int.from_bytes(self.nonce[2 * i:2 * i + 2], "little") for i in range(8)]
        self.r1 = k1
        self.r2 = bytes(16)
        self.r3 = _xor128(k0, self.nonce) if self.variant == "LOL-DOUBLE" else bytes(16)
        self.r4 = bytes(16)

        # 12 initialization rounds feeding FSM output back into LFSR state
        for r in range(12):
            ks = self._step(init_round=True, round_idx=r)
            for i in range(8):
                w = int.from_bytes(ks[2 * i:2 * i + 2], "little")
                self.lfsr_a[i] ^= w
            if r == 10:
                for i in range(8):
                    self.lfsr_b[i] ^= int.from_bytes(k0[2 * i:2 * i + 2], "little")
            elif r == 11:
                for i in range(8):
                    self.lfsr_b[i] ^= int.from_bytes(k1[2 * i:2 * i + 2], "little")

        # Advance counter blocks if requested
        for _ in range(self.counter):
            self._step(init_round=False, round_idx=0)

    def _step(self, init_round: bool = False, round_idx: int = 0) -> bytes:
        t1 = bytes(b for w in self.lfsr_a for b in w.to_bytes(2, "little"))
        t2 = bytes(b for w in self.lfsr_b for b in w.to_bytes(2, "little"))

        # Keystream generation
        z = _xor128(_add32_lane(t1, self.r1), self.r2)
        if self.variant == "LOL-DOUBLE":
            z2 = _xor128(_add32_lane(t2, self.r3), self.r4)
            z = _xor128(z, _permute_sigma(z2))

        # FSM update with AES round function (MixColumns o ShiftRows o SubBytes o AddRoundKey)
        rc = bytes([round_idx & 0xFF]) + bytes(15) if init_round else bytes(16)
        new_r1 = aes_enc_round(_add32_lane(self.r2, t2), rc)
        new_r2 = aes_enc_round(_permute_sigma(self.r1), bytes(16))
        if self.variant == "LOL-DOUBLE":
            new_r3 = aes_enc_round(_add32_lane(self.r4, t1), rc)
            new_r4 = aes_enc_round(_permute_sigma(self.r3), bytes(16))
            self.r3, self.r4 = new_r3, new_r4
        self.r1, self.r2 = new_r1, new_r2

        # LFSR update
        _lfsr_block_step(self.lfsr_a, poly_offset=0)
        _lfsr_block_step(self.lfsr_b, poly_offset=4)
        return z

    def keystream(self, length: int) -> bytes:
        out = bytearray()
        while len(out) < length:
            out.extend(self._step())
        return bytes(out[:length])

    def encrypt_bytes(self, data: bytes) -> bytes:
        self._init_state()
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
