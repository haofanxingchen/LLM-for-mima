"""Reference implementation of Joltik-BC (Jean-Nikolic-Peyrin CAESAR lightweight TBC).

64-bit tweakable block cipher (4x4 nibble state) using the TWEAKEY framework:
  - Joltik-BC-64-64 (128-bit tweakey = TK1||TK2, 24 rounds)
  - Joltik-BC-64-128 (192-bit tweakey = TK1||TK2||TK3, 32 rounds)
  - 4-bit Piccolo involutive-like S-box, ShiftRows [0,1,2,3], and involutive
    Hadamard MDS MixColumns [[1,4,9,13],[4,1,13,9],[9,13,1,4],[13,9,4,1]] over
    GF(2^4) modulo x^4 + x + 1 (BN=5, M^2 = I).
"""

from __future__ import annotations

from typing import List, Optional

# Joltik-BC 4-bit S-box (same as Piccolo S-box, optimal 4-bit: DU=4, NL=4)
SBOX = [14, 4, 11, 2, 3, 8, 0, 9, 1, 10, 7, 15, 6, 12, 5, 13]
INV_SBOX = [0] * 16
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

# Involutive Hadamard MDS matrix over GF(2^4) mod (x^4 + x + 1 = 0x13)
MDS_MATRIX = [
    [1, 4, 9, 13],
    [4, 1, 13, 9],
    [9, 13, 1, 4],
    [13, 9, 4, 1],
]

# TWEAKEY nibble permutation h (same cell ordering as Deoxys-BC)
H_PERM = [1, 6, 11, 12, 5, 10, 15, 0, 9, 14, 3, 4, 13, 2, 7, 8]
_SR = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
_ISR = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]


def _gf4_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(4):
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x10:
            a ^= 0x13
        b >>= 1
    return res & 0xF


def _bytes_to_nibbles(data: bytes) -> List[int]:
    out: List[int] = []
    for b in data:
        out.append((b >> 4) & 0xF)
        out.append(b & 0xF)
    return out


def _nibbles_to_bytes(nibs: List[int]) -> bytes:
    return bytes(((nibs[2 * i] & 0xF) << 4) | (nibs[2 * i + 1] & 0xF) for i in range(len(nibs) // 2))


def _mix_columns(s: List[int]) -> List[int]:
    """Involutive MDS MixColumns on 4x4 column-major nibble state."""
    out = [0] * 16
    for c in range(4):
        col = s[4 * c : 4 * c + 4]
        for r in range(4):
            acc = 0
            for k in range(4):
                acc ^= _gf4_mul(MDS_MATRIX[r][k], col[k])
            out[4 * c + r] = acc
    return out


def _tk2_lfsr(x: int) -> int:
    # Multiply by 2 in GF(2^4) / (x^4 + x + 1)
    return _gf4_mul(x, 2)


def _tk3_lfsr(x: int) -> int:
    # Multiply by 4 (or inverse 2^-1 = 9) in GF(2^4)
    return _gf4_mul(x, 9)


def _rcon_nibs(r: int) -> List[int]:
    # Round constant injected into top two nibbles of column 0 & 1
    rc = [0] * 16
    rc[0] = 1
    rc[1] = 2
    rc[2] = 4
    rc[3] = 8
    rc[4] = (r >> 4) & 0xF
    rc[5] = r & 0xF
    rc[6] = (r >> 4) & 0xF
    rc[7] = r & 0xF
    return rc


class JoltikCipher:
    """CAESAR Joltik-BC-64-64 / Joltik-BC-64-128 lightweight tweakable block cipher."""

    block_bytes = 8

    def __init__(self, key: bytes, tweak: bytes = b"", variant: Optional[str] = None):
        if len(key) not in (8, 16):
            raise ValueError("Joltik-BC key must be 8 bytes (Joltik-BC-64-64) or 16 bytes")
        self.key = key
        self.key_bytes = len(key)
        self.tweak = tweak if tweak else bytes(8)
        self.variant = variant or ("Joltik-BC-64-64" if len(key) == 8 else "Joltik-BC-64-128")
        self.rounds = 24 if len(key) == 8 else 32
        self.rtks = self._expand_tweakey()

    def _expand_tweakey(self) -> List[List[int]]:
        tk1 = _bytes_to_nibbles(self.tweak[:8])
        tk2 = _bytes_to_nibbles(self.key[:8])
        tk3 = _bytes_to_nibbles(self.key[8:16]) if len(self.key) == 16 else None
        rtks: List[List[int]] = []
        for r in range(self.rounds + 1):
            rc = _rcon_nibs(r)
            if tk3 is None:
                rtk = [tk1[i] ^ tk2[i] ^ rc[i] for i in range(16)]
            else:
                rtk = [tk1[i] ^ tk2[i] ^ tk3[i] ^ rc[i] for i in range(16)]
            rtks.append(rtk)
            tk1 = [tk1[H_PERM[i]] for i in range(16)]
            tk2 = [_tk2_lfsr(tk2[H_PERM[i]]) for i in range(16)]
            if tk3 is not None:
                tk3 = [_tk3_lfsr(tk3[H_PERM[i]]) for i in range(16)]
        return rtks

    def encrypt_block(self, block: bytes) -> bytes:
        s = _bytes_to_nibbles(block)
        for r in range(self.rounds):
            s = [s[i] ^ self.rtks[r][i] for i in range(16)]
            s = [SBOX[x] for x in s]
            s = [s[idx] for idx in _SR]
            s = _mix_columns(s)
        s = [s[i] ^ self.rtks[self.rounds][i] for i in range(16)]
        return _nibbles_to_bytes(s)

    def decrypt_block(self, block: bytes) -> bytes:
        s = _bytes_to_nibbles(block)
        s = [s[i] ^ self.rtks[self.rounds][i] for i in range(16)]
        for r in range(self.rounds - 1, -1, -1):
            s = _mix_columns(s)  # involutive MDS!
            s = [s[idx] for idx in _ISR]
            s = [INV_SBOX[x] for x in s]
            s = [s[i] ^ self.rtks[r][i] for i in range(16)]
        return _nibbles_to_bytes(s)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
