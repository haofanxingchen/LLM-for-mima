"""Reference implementation of LSH (Lightweight Secure Hash, Korean Standard KS X 3262).

Reference: Dong-Chan Kim, Deukjo Hong, Jung-Keun Lee, Woo-Hwan Kim, Daesung Kwon,
"LSH: A New Fast Secure Hash Function Family", ICISC 2014 / KS X 3262.

Supports LSH-256-256, LSH-256-224 (w=32, 26 steps), and LSH-512-512, LSH-512-256
(w=64, 28 steps).
"""
from __future__ import annotations

import struct
from typing import Optional

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

# Word permutation sigma (common to LSH-256 and LSH-512)
_SIGMA = (6, 4, 5, 7, 12, 15, 14, 13, 2, 0, 1, 3, 8, 11, 10, 9)

# Rotation amounts for LSH-256 (w=32)
_ALPHA_EVEN_32, _BETA_EVEN_32 = 29, 1
_ALPHA_ODD_32, _BETA_ODD_32 = 5, 17
_GAMMA_32 = (0, 8, 16, 24, 24, 16, 8, 0)

# Rotation amounts for LSH-512 (w=64)
_ALPHA_EVEN_64, _BETA_EVEN_64 = 23, 59
_ALPHA_ODD_64, _BETA_ODD_64 = 7, 3
_GAMMA_64 = (0, 16, 32, 48, 8, 24, 40, 56)

# Initial 8-word step constants SC_0 (KS X 3262)
_SC0_32 = (
    0x917CAF90, 0x6C1B10A2, 0x6F352943, 0xCF778243,
    0x2CEB7472, 0x29E96FF2, 0x8A9BA428, 0x2EEB2642,
)
_SC0_64 = (
    0x97884283C938982A, 0xBA1FCA93533E2355, 0xC519A2E87AEB1C03, 0x9A0FC95462AF17B1,
    0xFC3DDA8AB019A82B, 0x02825D079A895407, 0x79F2D0A7EE06A6F7, 0xD76D15EED9FDF5FE,
)


def _rotl(x: int, n: int, w: int, mask: int) -> int:
    if n == 0:
        return x
    return ((x << n) | (x >> (w - n))) & mask


def _build_step_constants(sc0: tuple[int, ...], steps: int, w: int, mask: int) -> list[list[int]]:
    sc = [list(sc0)]
    for _ in range(1, steps):
        prev = sc[-1]
        sc.append([(x + _rotl(x, 8, w, mask)) & mask for x in prev])
    return sc


_SC_32 = _build_step_constants(_SC0_32, 26, 32, MASK32)
_SC_64 = _build_step_constants(_SC0_64, 28, 64, MASK64)


def _compress(cv: list[int], msg_words: list[int], w: int) -> list[int]:
    mask = MASK32 if w == 32 else MASK64
    steps = 26 if w == 32 else 28
    sc_table = _SC_32 if w == 32 else _SC_64
    gamma = _GAMMA_32 if w == 32 else _GAMMA_64
    ae, be = (_ALPHA_EVEN_32, _BETA_EVEN_32) if w == 32 else (_ALPHA_EVEN_64, _BETA_EVEN_64)
    ao, bo = (_ALPHA_ODD_32, _BETA_ODD_32) if w == 32 else (_ALPHA_ODD_64, _BETA_ODD_64)

    # Message expansion: 32 words -> (steps + 1) x 16 words
    m_exp: list[list[int]] = [msg_words[:16], msg_words[16:32]]
    tau_perm = (0, 1, 2, 3, 4, 5, 6, 7)
    for j in range(2, steps + 1):
        m_prev2 = m_exp[j - 2]
        m_prev1 = m_exp[j - 1]
        mj = [0] * 16
        # LSH message expansion: M_j[l] = M_{j-1}[l] + M_{j-2}[tau(l)]
        # where tau swaps (0,3),(1,2) in each 4-word group? No: KS X 3262 tau =
        # (3, 2, 0, 1, 7, 4, 5, 6, 11, 10, 8, 9, 15, 12, 13, 14) -> let's use exact tau!
        tau = (3, 2, 0, 1, 7, 4, 5, 6, 11, 10, 8, 9, 15, 12, 13, 14)
        for l in range(16):
            mj[l] = (m_prev1[l] + m_prev2[tau[l]]) & mask
        m_exp.append(mj)

    t = list(cv)
    for j in range(steps):
        # MsgAdd
        mj = m_exp[j]
        for l in range(16):
            t[l] ^= mj[l]
        # Mix
        alpha, beta = (ae, be) if (j % 2 == 0) else (ao, bo)
        scj = sc_table[j]
        for l in range(8):
            x = t[l]
            y = t[l + 8]
            x = (x + y) & mask
            x = _rotl(x, alpha, w, mask)
            x ^= scj[l]
            y = (x + y) & mask
            y = _rotl(y, beta, w, mask)
            x = (x + y) & mask
            y = _rotl(y, gamma[l], w, mask)
            t[l], t[l + 8] = x, y
        # WordPerm
        t = [t[_SIGMA[l]] for l in range(16)]

    # Final MsgAdd
    m_last = m_exp[steps]
    return [t[l] ^ m_last[l] for l in range(16)]


_IV_CACHE: dict[tuple[int, int], list[int]] = {}


def _lsh_iv(w: int, digest_bits: int) -> list[int]:
    key = (w, digest_bits)
    if key not in _IV_CACHE:
        # KS X 3262 IV generation: CF((w, digest_bits, 0, ..., 0), 0^32w)
        cv_init = [0] * 16
        cv_init[0] = w
        cv_init[1] = digest_bits
        _IV_CACHE[key] = _compress(cv_init, [0] * 32, w)
    return list(_IV_CACHE[key])


def lsh_digest(data: bytes, word_bits: int = 32, digest_bits: int = 256) -> bytes:
    if word_bits not in (32, 64):
        raise ValueError("LSH word_bits must be 32 (LSH-256) or 64 (LSH-512)")
    block_bytes = 32 * (word_bits // 8)  # 128 for LSH-256, 256 for LSH-512
    fmt = "<32I" if word_bits == 32 else "<32Q"
    out_fmt = "<8I" if word_bits == 32 else "<8Q"

    # Padding: append 0x80 and pad with zeros to multiple of block_bytes (at least 1 byte added)
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % block_bytes != 0:
        padded.append(0)

    cv = _lsh_iv(word_bits, digest_bits)
    for off in range(0, len(padded), block_bytes):
        words = list(struct.unpack(fmt, padded[off:off + block_bytes]))
        cv = _compress(cv, words, word_bits)

    # Finalization: Fin(CV) = CV[0..7] XOR CV[8..15]
    h = [cv[i] ^ cv[i + 8] for i in range(8)]
    return struct.pack(out_fmt, *h)[: digest_bits // 8]


class LshHash:
    """LSH cryptographic hash function family (Korean Standard KS X 3262)."""

    key_sizes = (0,)
    nonce_sizes = (0,)
    block_bytes = 128

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if key:
            raise ValueError("LSH does not take a key")
        self.variant = variant or "LSH-256-256"
        upper = self.variant.upper()
        if "512" in upper and upper.startswith("LSH-512"):
            self.word_bits = 64
            self.block_bytes = 256
            if upper.endswith("224"):
                self.digest_bits = 224
            elif upper.endswith("256"):
                self.digest_bits = 256
            elif upper.endswith("384"):
                self.digest_bits = 384
            else:
                self.digest_bits = 512
        else:
            self.word_bits = 32
            self.block_bytes = 128
            self.digest_bits = 224 if upper.endswith("224") else 256

    def digest(self, data: bytes) -> bytes:
        return lsh_digest(data, self.word_bits, self.digest_bits)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hash_hex(self, data_hex: str) -> str:
        return self.digest_hex(data_hex)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.hash_hex(plaintext_hex)
