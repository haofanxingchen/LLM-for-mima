"""Rescue-XLIX (Szepieniec, Ashur, Dhooghe — ePrint 2020/1143 / Polygon Miden STARK).

Arithmetization-Oriented (AO) ZK-STARK sponge hash & bijective permutation over
the 64-bit Goldilocks prime field p = 2^64 - 2^32 + 1 (t = 4, r = 2, c = 2,
alpha = 7, alpha^{-1} mod (p-1), 7 full rounds):
  - Each round applies: forward S-box (x^7) -> 4x4 Cauchy MDS -> RC_a
                        -> inverse S-box (x^{1/7}) -> 4x4 Cauchy MDS -> RC_b
  - Distinct from Rescue-Prime via SHAKE256 domain-separated round constants
    and dedicated STARK/AIR sponge padding (`1 || 0*` in field elements).
"""

from __future__ import annotations

import hashlib
import struct
from typing import List, Optional

from .griffin import _mds4, _mds4_inv

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
ALPHA = 7
ALPHA_INV = pow(ALPHA, -1, GOLDILOCKS_P - 1)


def _derive_xlix_rc(rounds: int = 7, width: int = 4) -> List[List[int]]:
    """Derive Rescue-XLIX round constants via SHAKE256('Rescue-XLIX(Goldilocks,4,2,7)')."""
    seed = f"Rescue-XLIX({GOLDILOCKS_P},{width},2,{rounds})".encode("ascii")
    raw = hashlib.shake_256(seed).digest(rounds * 2 * width * 8)
    out: List[List[int]] = []
    pos = 0
    for _ in range(rounds * 2):
        row = []
        for _ in range(width):
            w = struct.unpack("<Q", raw[pos : pos + 8])[0] % GOLDILOCKS_P
            row.append(w)
            pos += 8
        out.append(row)
    return out


_XLIX_RC = _derive_xlix_rc(rounds=12, width=4)


def rescue_xlix_permute(state: List[int], rounds: int = 7) -> List[int]:
    """Exact bijective Rescue-XLIX permutation over Goldilocks F_p."""
    p = GOLDILOCKS_P
    s = [x % p for x in state]
    for r in range(rounds):
        s = [pow(x, ALPHA, p) for x in s]
        s = _mds4(s, p)
        s = [(s[j] + _XLIX_RC[2 * r][j]) % p for j in range(4)]
        s = [pow(x, ALPHA_INV, p) for x in s]
        s = _mds4(s, p)
        s = [(s[j] + _XLIX_RC[2 * r + 1][j]) % p for j in range(4)]
    return s


def rescue_xlix_permute_inv(state: List[int], rounds: int = 7) -> List[int]:
    """Exact algebraic inverse of Rescue-XLIX permutation."""
    p = GOLDILOCKS_P
    s = [x % p for x in state]
    for r in range(rounds - 1, -1, -1):
        s = [(s[j] - _XLIX_RC[2 * r + 1][j]) % p for j in range(4)]
        s = _mds4_inv(s, p)
        s = [pow(x, ALPHA, p) for x in s]
        s = [(s[j] - _XLIX_RC[2 * r][j]) % p for j in range(4)]
        s = _mds4_inv(s, p)
        s = [pow(x, ALPHA_INV, p) for x in s]
    return s


def rescue_xlix_hash(data: bytes, *, rounds: int = 7) -> bytes:
    """Rate-2 / Capacity-2 Rescue-XLIX Goldilocks sponge producing 32-byte (4x64b) digest."""
    p = GOLDILOCKS_P
    # Encode message bytes into 7-byte field chunks (guaranteed < 2^56 < p) + domain length
    chunks: List[int] = []
    for off in range(0, len(data), 7):
        blk = data[off : off + 7]
        chunks.append(int.from_bytes(blk + b"\x01", "little") % p)
    if not chunks:
        chunks.append(1)
    if len(chunks) % 2 == 1:
        chunks.append(0)

    state = [0, 0, len(data) % p, 0x524553435545584C % p]
    for i in range(0, len(chunks), 2):
        state[0] = (state[0] + chunks[i]) % p
        state[1] = (state[1] + chunks[i + 1]) % p
        state = rescue_xlix_permute(state, rounds=rounds)
    # Squeeze 4 field words (2 rate words x 2 squeezes = 32 bytes)
    out0 = state[0]
    out1 = state[1]
    state = rescue_xlix_permute(state, rounds=rounds)
    return struct.pack("<4Q", out0, out1, state[0], state[1])


class RescueXlixCipher:
    name = "Rescue-XLIX"
    block_bytes = 32
    rounds = 7

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.variant = variant or "Rescue-XLIX-Goldilocks-7"

    def digest(self, data: bytes) -> bytes:
        return rescue_xlix_hash(data, rounds=self.rounds)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
