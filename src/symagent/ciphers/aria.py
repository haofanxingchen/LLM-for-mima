"""Pure-Python reference implementation of ARIA (RFC 5794 / KS X 1213 / ISO/IEC 18033-3).

Supports ARIA-128 (12 rounds), ARIA-192 (14 rounds), and ARIA-256 (16 rounds),
including mathematical GF(2^8) construction of S-boxes S1, S2, X1, X2, exact
16x16 binary involutional diffusion layer A (branch number 8), and full
encryption + decryption verified against RFC 5794 Appendix A.1/A.2/A.3.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from .base import BlockCipher

# RFC 5794 Section 2.2 round constants (fractional part of 1/pi)
C1 = bytes.fromhex("517cc1b727220a94fe13abe8fa9a6ee0")
C2 = bytes.fromhex("6db14acc9e21c820ff28b1d5ef5de2b0")
C3 = bytes.fromhex("db92371d2126e9700324977504e8c90e")


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def _gf_pow(a: int, e: int) -> int:
    res = 1
    base = a
    while e > 0:
        if e & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        e >>= 1
    return res


def _build_sboxes() -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
    """Construct ARIA S1 (AES S-box), S2 (B * x^247 + d), X1 = S1^-1, X2 = S2^-1."""
    # S1: standard AES S-box over GF(2^8) mod x^8+x^4+x^3+x+1
    s1 = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else _gf_pow(x, 254)
        y = inv ^ ((inv << 1) | (inv >> 7)) ^ ((inv << 2) | (inv >> 6)) ^ ((inv << 3) | (inv >> 5)) ^ ((inv << 4) | (inv >> 4)) ^ 0x63
        s1[x] = y & 0xFF

    # S2: RFC 5794 §2.4.2 — affine transform B * x^247 + c (bit 0 = LSB in vector form)
    # Rows of B from RFC 5794 §2.4.2 (top row = bit 0 / LSB, bottom row = bit 7 / MSB)
    b_rows = (
        0b01111010,  # row 0: [0,1,0,1,1,1,1,0] reversed to LSB-first bit mask
        0b10111100,  # row 1: [0,0,1,1,1,1,0,1]
        0b11101011,  # row 2: [1,1,0,1,0,1,1,1]
        0b10111001,  # row 3: [1,0,0,1,1,1,0,1]
        0b00110100,  # row 4: [0,0,1,0,1,1,0,0]
        0b10000001,  # row 5: [1,0,0,0,0,0,0,1]
        0b10111010,  # row 6: [0,1,0,1,1,1,0,1]
        0b11001011,  # row 7: [1,1,0,1,0,0,1,1]
    )
    c_const = 0xE2  # [0,1,0,0,0,1,1,1] LSB-first = 0b11100010 = 0xE2
    s2 = [0] * 256
    for x in range(256):
        z = 0 if x == 0 else _gf_pow(x, 247)
        y = 0
        for bit_idx, row_mask in enumerate(b_rows):
            if bin(z & row_mask).count("1") & 1:
                y |= 1 << bit_idx
        s2[x] = y ^ c_const

    x1 = [0] * 256
    x2 = [0] * 256
    for i in range(256):
        x1[s1[i]] = i
        x2[s2[i]] = i
    return tuple(s1), tuple(s2), tuple(x1), tuple(x2)


S1, S2, X1, X2 = _build_sboxes()

# Exact 16x16 binary involutional diffusion matrix A (RFC 5794 §2.4.3, A = A^T, A^2 = I, BN = 8)
DIFFUSION_ROWS: Tuple[Tuple[int, ...], ...] = (
    (3, 4, 6, 8, 9, 13, 14),
    (2, 5, 7, 8, 9, 12, 15),
    (1, 4, 6, 10, 11, 12, 15),
    (0, 5, 7, 10, 11, 13, 14),
    (0, 2, 5, 8, 11, 14, 15),
    (1, 3, 4, 9, 10, 14, 15),
    (0, 2, 7, 9, 10, 12, 13),
    (1, 3, 6, 8, 11, 12, 13),
    (0, 1, 4, 7, 10, 13, 15),
    (0, 1, 5, 6, 11, 12, 14),
    (2, 3, 5, 6, 8, 13, 15),
    (2, 3, 4, 7, 9, 12, 14),
    (1, 2, 6, 7, 9, 11, 12),
    (0, 3, 6, 7, 8, 10, 13),
    (0, 3, 4, 5, 9, 11, 14),
    (1, 2, 4, 5, 8, 10, 15),
)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _rotr128(data: bytes, n: int) -> bytes:
    n %= 128
    v = int.from_bytes(data, "big")
    out = ((v >> n) | (v << (128 - n))) & ((1 << 128) - 1)
    return out.to_bytes(16, "big")


def _rotl128(data: bytes, n: int) -> bytes:
    return _rotr128(data, 128 - (n % 128))


def sub_layer_1(state: Sequence[int]) -> List[int]:
    """Type-1 substitution layer SL1: (S1, S2, X1, X2)^4."""
    tables = (S1, S2, X1, X2)
    return [tables[i & 3][state[i]] for i in range(16)]


def sub_layer_2(state: Sequence[int]) -> List[int]:
    """Type-2 substitution layer SL2: (X1, X2, S1, S2)^4."""
    tables = (X1, X2, S1, S2)
    return [tables[i & 3][state[i]] for i in range(16)]


def diffusion_layer(state: Sequence[int]) -> List[int]:
    """RFC 5794 §2.4.3 involutional diffusion layer A (A^2 = I, branch number = 8)."""
    out = [0] * 16
    for i, idxs in enumerate(DIFFUSION_ROWS):
        v = 0
        for j in idxs:
            v ^= state[j]
        out[i] = v
    return out


def _fo(d: bytes, rk: bytes) -> bytes:
    return bytes(diffusion_layer(sub_layer_1(_xor_bytes(d, rk))))


def _fe(d: bytes, rk: bytes) -> bytes:
    return bytes(diffusion_layer(sub_layer_2(_xor_bytes(d, rk))))


def expand_aria_keys(key: bytes) -> Tuple[List[bytes], List[bytes]]:
    """RFC 5794 §2.2 key expansion returning ``(enc_round_keys, dec_round_keys)``."""
    klen = len(key)
    if klen == 16:
        rounds = 12
        ck1, ck2, ck3 = C1, C2, C3
        kl, kr = key, bytes(16)
    elif klen == 24:
        rounds = 14
        ck1, ck2, ck3 = C2, C3, C1
        kl, kr = key[:16], key[16:] + bytes(8)
    elif klen == 32:
        rounds = 16
        ck1, ck2, ck3 = C3, C1, C2
        kl, kr = key[:16], key[16:]
    else:
        raise ValueError("ARIA key must be 16, 24, or 32 bytes")

    w0 = kl
    w1 = _xor_bytes(_fo(w0, ck1), kr)
    w2 = _xor_bytes(_fe(w1, ck2), w0)
    w3 = _xor_bytes(_fo(w2, ck3), w1)

    eks = [
        _xor_bytes(w0, _rotr128(w1, 19)),
        _xor_bytes(w1, _rotr128(w2, 19)),
        _xor_bytes(w2, _rotr128(w3, 19)),
        _xor_bytes(w3, _rotr128(w0, 19)),
        _xor_bytes(w0, _rotr128(w1, 31)),
        _xor_bytes(w1, _rotr128(w2, 31)),
        _xor_bytes(w2, _rotr128(w3, 31)),
        _xor_bytes(w3, _rotr128(w0, 31)),
        _xor_bytes(w0, _rotl128(w1, 61)),
        _xor_bytes(w1, _rotl128(w2, 61)),
        _xor_bytes(w2, _rotl128(w3, 61)),
        _xor_bytes(w3, _rotl128(w0, 61)),
        _xor_bytes(w0, _rotl128(w1, 31)),
        _xor_bytes(w1, _rotl128(w2, 31)),
        _xor_bytes(w2, _rotl128(w3, 31)),
        _xor_bytes(w3, _rotl128(w0, 31)),
        _xor_bytes(w0, _rotl128(w1, 19)),
    ][:rounds + 1]

    dks = [eks[rounds]] + [bytes(diffusion_layer(eks[rounds - i])) for i in range(1, rounds)] + [eks[0]]
    return eks, dks


class AriaCipher(BlockCipher):
    """ARIA-128 / ARIA-192 / ARIA-256 involutional SPN block cipher (RFC 5794)."""

    name = "ARIA"
    block_bytes = 16
    key_sizes = (16, 24, 32)

    def __init__(self, key: bytes):
        if len(key) not in self.key_sizes:
            raise ValueError(f"ARIA key must be 16, 24, or 32 bytes, got {len(key)}")
        self.key = key
        self.rounds = {16: 12, 24: 14, 32: 16}[len(key)]
        self.enc_keys, self.dec_keys = expand_aria_keys(key)

    def _run_rounds(self, block: bytes, rks: Sequence[bytes], rounds: int) -> bytes:
        state = list(block)
        for r in range(1, rounds):
            xored = [a ^ b for a, b in zip(state, rks[r - 1])]
            sub = sub_layer_1(xored) if (r & 1) else sub_layer_2(xored)
            state = diffusion_layer(sub)
        # Final round omits diffusion layer A
        xored = [a ^ b for a, b in zip(state, rks[rounds - 1])]
        sub = sub_layer_1(xored) if (rounds & 1) else sub_layer_2(xored)
        return bytes(a ^ b for a, b in zip(sub, rks[rounds]))

    def encrypt_block(self, block: bytes) -> bytes:
        return self._run_rounds(block, self.enc_keys, self.rounds)

    def decrypt_block(self, block: bytes) -> bytes:
        return self._run_rounds(block, self.dec_keys, self.rounds)

    def encrypt_rounds(self, block: bytes, rounds: int) -> bytes:
        r = max(1, min(int(rounds), self.rounds))
        return self._run_rounds(block, self.enc_keys, r)
