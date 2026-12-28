"""Reference implementation of ForkSkinny-64-192 (ASIACRYPT 2019 / NIST LWC R2 Forkcipher).

Expanding tweakable block cipher mapping a 64-bit plaintext + 192-bit tweakey
to two 64-bit ciphertext blocks (C0, C1) via SKINNY-64/192 rounds:
  - r_init = 17 shared rounds -> fork state L
  - Branch 0 (C0): 23 SKINNY rounds continuing from L with rounds 17..39
  - Branch 1 (C1): XOR 64-bit branch constant BC into L, then 23 SKINNY rounds 40..62
Exact invertibility from either C0 or C1 recovers both plaintext M and the sibling block.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from .skinny import SBOX4

INV_SBOX4 = [0] * 16
for _i, _v in enumerate(SBOX4):
    INV_SBOX4[_v] = _i

# ForkSkinny-64-192 parameters (Andreeva et al., ASIACRYPT 2019)
R_INIT = 17
R_0 = 23
R_1 = 23
BRANCH_CONST_64 = [0x1, 0x2, 0x4, 0x9, 0x8, 0x2, 0x4, 0x9, 0x1, 0x2, 0x4, 0x9, 0x8, 0x2, 0x4, 0x9]
_PT = [9, 15, 8, 13, 10, 14, 12, 11, 0, 1, 2, 3, 4, 5, 6, 7]


def _gen_rc(total: int) -> List[int]:
    rc = 0
    out = []
    for _ in range(total):
        rc = ((rc << 1) | (((rc >> 5) ^ (rc >> 4) ^ 1) & 1)) & 0x3F
        out.append(rc)
    return out


def _lfsr2(x: int) -> int:
    return (((x << 1) & 0xF) | (((x >> 3) ^ (x >> 2)) & 1)) & 0xF


def _lfsr3(x: int) -> int:
    return (((x >> 1) & 0x7) | ((((x >> 0) ^ (x >> 3)) & 1) << 3)) & 0xF


def _expand_tks(tweakey24: bytes, total_rounds: int) -> List[List[int]]:
    def to_nibs(b8: bytes) -> List[int]:
        out = []
        for x in b8:
            out.append((x >> 4) & 0xF)
            out.append(x & 0xF)
        return out

    tk1 = to_nibs(tweakey24[0:8])
    tk2 = to_nibs(tweakey24[8:16])
    tk3 = to_nibs(tweakey24[16:24])
    rtks: List[List[int]] = []
    for _ in range(total_rounds):
        rtks.append([tk1[i] ^ tk2[i] ^ tk3[i] for i in range(8)])
        tk1 = [tk1[p] for p in _PT]
        tk2 = [tk2[p] for p in _PT]
        tk3 = [tk3[p] for p in _PT]
        for i in range(8):
            tk2[i] = _lfsr2(tk2[i])
            tk3[i] = _lfsr3(tk3[i])
    return rtks


def _skinny64_round(s: List[int], rc: int, rtk8: List[int]) -> List[int]:
    s = [SBOX4[x] for x in s]
    s[0] ^= rc & 0xF
    s[4] ^= (rc >> 4) & 0x3
    s[8] ^= 0x2
    for i in range(8):
        s[i] ^= rtk8[i]
    # ShiftRows
    sr = [
        s[0], s[1], s[2], s[3],
        s[7], s[4], s[5], s[6],
        s[10], s[11], s[8], s[9],
        s[13], s[14], s[15], s[12],
    ]
    # MixColumns
    out = [0] * 16
    for c in range(4):
        r0, r1, r2, r3 = sr[c], sr[4 + c], sr[8 + c], sr[12 + c]
        out[c] = r0 ^ r2 ^ r3
        out[4 + c] = r0
        out[8 + c] = r1 ^ r2
        out[12 + c] = r0 ^ r2
    return out


def _skinny64_inv_round(s: List[int], rc: int, rtk8: List[int]) -> List[int]:
    # InvMixColumns
    im = [0] * 16
    for c in range(4):
        y0, y1, y2, y3 = s[c], s[4 + c], s[8 + c], s[12 + c]
        r0 = y1
        r2 = y1 ^ y3
        r1 = y2 ^ r2
        r3 = y0 ^ y3
        im[c], im[4 + c], im[8 + c], im[12 + c] = r0, r1, r2, r3
    # InvShiftRows
    isr = [
        im[0], im[1], im[2], im[3],
        im[5], im[6], im[7], im[4],
        im[10], im[11], im[8], im[9],
        im[15], im[12], im[13], im[14],
    ]
    for i in range(8):
        isr[i] ^= rtk8[i]
    isr[0] ^= rc & 0xF
    isr[4] ^= (rc >> 4) & 0x3
    isr[8] ^= 0x2
    return [INV_SBOX4[x] for x in isr]


class ForkSkinnyCipher:
    """ForkSkinny-64-192 expanding tweakable block cipher (64-bit PT -> 128-bit C0||C1)."""

    block_bytes = 8
    key_bytes = 16

    def __init__(self, key: bytes, tweak: bytes = b"", variant: Optional[str] = None):
        if len(key) not in (16, 24):
            raise ValueError("ForkSkinny-64-192 requires 16-byte key (+ 8-byte tweak) or 24-byte tweakey")
        self.key = key
        self.tweak = tweak if tweak else bytes(8)
        self.variant = variant or "ForkSkinny-64-192"
        tk24 = key if len(key) == 24 else (key + self.tweak[:8])
        total = R_INIT + R_0 + R_1
        self.rcs = _gen_rc(total)
        self.rtks = _expand_tks(tk24, total)

    def fork_encrypt(self, block8: bytes) -> Tuple[bytes, bytes]:
        s = []
        for b in block8:
            s.append((b >> 4) & 0xF)
            s.append(b & 0xF)
        for r in range(R_INIT):
            s = _skinny64_round(s, self.rcs[r], self.rtks[r])
        s0 = list(s)
        for r in range(R_INIT, R_INIT + R_0):
            s0 = _skinny64_round(s0, self.rcs[r], self.rtks[r])
        s1 = [s[i] ^ BRANCH_CONST_64[i] for i in range(16)]
        for r in range(R_INIT + R_0, R_INIT + R_0 + R_1):
            s1 = _skinny64_round(s1, self.rcs[r], self.rtks[r])
        c0 = bytes((s0[2 * i] << 4) | s0[2 * i + 1] for i in range(8))
        c1 = bytes((s1[2 * i] << 4) | s1[2 * i + 1] for i in range(8))
        return c0, c1

    def fork_decrypt_from_c0(self, c0: bytes) -> Tuple[bytes, bytes]:
        s = []
        for b in c0:
            s.append((b >> 4) & 0xF)
            s.append(b & 0xF)
        for r in range(R_INIT + R_0 - 1, R_INIT - 1, -1):
            s = _skinny64_inv_round(s, self.rcs[r], self.rtks[r])
        # Compute C1 from recovered fork state
        s1 = [s[i] ^ BRANCH_CONST_64[i] for i in range(16)]
        for r in range(R_INIT + R_0, R_INIT + R_0 + R_1):
            s1 = _skinny64_round(s1, self.rcs[r], self.rtks[r])
        for r in range(R_INIT - 1, -1, -1):
            s = _skinny64_inv_round(s, self.rcs[r], self.rtks[r])
        pt = bytes((s[2 * i] << 4) | s[2 * i + 1] for i in range(8))
        c1 = bytes((s1[2 * i] << 4) | s1[2 * i + 1] for i in range(8))
        return pt, c1

    def encrypt_hex(self, pt_hex: str) -> str:
        c0, c1 = self.fork_encrypt(bytes.fromhex(pt_hex))
        return (c0 + c1).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        pt, c1 = self.fork_decrypt_from_c0(raw[:8])
        if c1 != raw[8:16]:
            raise ValueError("ForkSkinny sibling branch C1 mismatch")
        return pt.hex()
