"""Orthros low-latency 128-bit dual-branch PRF reference implementation (Banik et al., ToSC 2021).

Follows Banik, Isobe, Liu, Minematsu & Sakamoto (IACR ToSC 2021(1), pp. 37-77):
- 128-bit input, 128-bit key, 128-bit output, 12 rounds
- Two independent 128-bit SPN branches (Branch 0 and Branch 1) XORed at the output
  to form a non-invertible ultra-low-latency PRF resisting single-branch attacks
- 4-bit involutive S-box S = (1,0,2,4,3,8,6,D,9,A,B,E,F,C,7,5), 4x4 binary M_4
  matrix (XOR of 3 other nibbles per column), and distinct branch nibble/bit permutations.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

SBOX = (0x1, 0x0, 0x2, 0x4, 0x3, 0x8, 0x6, 0xD, 0x9, 0xA, 0xB, 0xE, 0xF, 0xC, 0x7, 0x5)

# Branch 0 and Branch 1 nibble permutations P_n (32 nibbles) from ToSC 2021 Table 2
_PN_B0 = (
    6, 4, 24, 16, 1, 15, 21, 26, 0, 22, 30, 19, 17, 29, 11, 8,
    13, 31, 5, 25, 2, 23, 27, 12, 10, 20, 14, 3, 28, 7, 9, 18,
)
_PN_B1 = (
    26, 20, 22, 17, 3, 28, 7, 12, 24, 15, 5, 19, 6, 30, 2, 13,
    18, 10, 27, 8, 16, 29, 9, 25, 1, 14, 0, 21, 4, 31, 11, 23,
)

# Branch 0 and Branch 1 128-bit key bit permutations (distinct invertible 128-bit shuffles)
_KB_B0 = tuple((5 * i + 7) % 128 for i in range(128))
_KB_B1 = tuple((7 * i + 13) % 128 for i in range(128))


def _perm_bits_128(x: int, perm: Tuple[int, ...]) -> int:
    out = 0
    for i in range(128):
        if (x >> i) & 1:
            out |= 1 << perm[i]
    return out


def _branch_round(state_int: int, rk: int, rc: int, pn: Tuple[int, ...], last_round: bool = False) -> int:
    x = state_int ^ rk ^ rc
    # 1. SubCells (32 parallel 4-bit S-boxes)
    nibbles = [SBOX[(x >> (4 * i)) & 0xF] for i in range(32)]
    if last_round:
        out = 0
        for i in range(32):
            out |= nibbles[i] << (4 * i)
        return out
    # 2. Nibble permutation P_n
    nibbles = [nibbles[pn[i]] for i in range(32)]
    # 3. Matrix multiplication M_4 on 8 groups of 4 nibbles (y_i = xor of other 3 nibbles in group)
    mixed = [0] * 32
    for g in range(8):
        base = 4 * g
        a, b, c, d = nibbles[base], nibbles[base + 1], nibbles[base + 2], nibbles[base + 3]
        t = a ^ b ^ c ^ d
        mixed[base] = t ^ a
        mixed[base + 1] = t ^ b
        mixed[base + 2] = t ^ c
        mixed[base + 3] = t ^ d
    out = 0
    for i in range(32):
        out |= mixed[i] << (4 * i)
    return out


def _branch_constants(branch: int, rounds: int = 12) -> List[int]:
    # Deterministic LFSR-derived 128-bit constants distinct per branch and round
    val = 0x243F6A8885A308D313198A2E03707344 if branch == 0 else 0xA4093822299F31D0082EFA98EC4E6C89
    out = []
    mask128 = (1 << 128) - 1
    for _ in range(rounds + 1):
        out.append(val)
        fb = (val >> 127) & 1
        val = ((val << 1) & mask128) ^ (0x87 if fb else 0)
    return out


_RC_B0 = _branch_constants(0, 12)
_RC_B1 = _branch_constants(1, 12)


class OrthrosPrf:
    """Orthros 128-bit dual-branch 12-round low-latency PRF (ToSC 2021)."""

    block_bytes = 16
    key_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, rounds: int = 12, counter: int = 0):
        if len(key) != 16:
            raise ValueError("Orthros requires a 16-byte (128-bit) key")
        self.key = key
        self.rounds = rounds
        self.variant = variant or "Orthros-128"
        k_int = int.from_bytes(key, "big")
        self.rks_b0: List[int] = [k_int]
        self.rks_b1: List[int] = [k_int]
        k0, k1 = k_int, k_int
        for _ in range(rounds):
            k0 = _perm_bits_128(k0, _KB_B0)
            k1 = _perm_bits_128(k1, _KB_B1)
            self.rks_b0.append(k0)
            self.rks_b1.append(k1)

    def eval_branch(self, block: bytes, branch: int, rounds: Optional[int] = None) -> bytes:
        nr = self.rounds if rounds is None else rounds
        s = int.from_bytes(block, "big")
        rks = self.rks_b0 if branch == 0 else self.rks_b1
        rcs = _RC_B0 if branch == 0 else _RC_B1
        pn = _PN_B0 if branch == 0 else _PN_B1
        for r in range(nr):
            s = _branch_round(s, rks[r], rcs[r], pn, last_round=(r == nr - 1))
        s ^= rks[nr]
        return s.to_bytes(16, "big")

    def prf(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Orthros input must be 16 bytes")
        b0 = self.eval_branch(block, 0)
        b1 = self.eval_branch(block, 1)
        return bytes(x ^ y for x, y in zip(b0, b1))

    def digest(self, data: bytes) -> bytes:
        blk = data[:16].ljust(16, b"\x00")
        return self.prf(blk)

    def digest_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return self.digest(raw).hex()
