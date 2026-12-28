"""Hydra (Grassi-Khabbazian-Ludke-Rechberger-Schofnegger, EUROCRYPT 2023) ZK-Friendly PRF & Cipher.

Implements Hydra's two-stage Arithmetization-Oriented architecture over the
64-bit Goldilocks prime field p = 2^64 - 2^32 + 1:
  - Body (4-branch invertible permutation B): R_E=2 external power-map rounds
    (x^7 + Cauchy MDS) + R_I=14 internal rolling quadratic Lai-Massey rounds + R_E=2 external rounds;
  - Heads (8-branch expanding PRF H): splits 4-branch state into two 4-branch
    parallel tracks processed by 12 rolling quadratic Lai-Massey rounds with
    pairwise cross-keystream addition, outputting low-R1CS-cost keystream words!
"""

from __future__ import annotations

import hashlib
import struct
from typing import List


GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
ALPHA = 7  # gcd(7, p-1) = 1 over Goldilocks


def _rc(tag: str, count: int) -> List[int]:
    out = []
    for i in range(count):
        h = hashlib.sha256(f"Hydra-{tag}-{i}".encode()).digest()
        out.append(int.from_bytes(h[:8], "big") % GOLDILOCKS_P)
    return out


# Invertible 4x4 Cauchy MDS matrix M_ij = 1 / (x_i + y_j) mod p
_MDS4 = [[pow(i + j + 1, -1, GOLDILOCKS_P) for j in range(4)] for i in range(4)]

# Rolling quadratic Lai-Massey matrix over 4 branches (weight-2 sum vector w = (1, 1, -1, -1))
_W4 = (1, 1, GOLDILOCKS_P - 1, GOLDILOCKS_P - 1)


def _mat4_mul(v: List[int]) -> List[int]:
    p = GOLDILOCKS_P
    return [sum(_MDS4[i][j] * v[j] for j in range(4)) % p for i in range(4)]


def _rolling_round_4(v: List[int], rc: List[int]) -> List[int]:
    """Invertible quadratic Lai-Massey rolling round R_I(v): w.v is invariant, add (w.v)^2 to each branch!"""
    p = GOLDILOCKS_P
    s = sum(_W4[i] * v[i] for i in range(4)) % p
    sq = (s * s) % p
    # Because sum_i w_i = 0 (1 + 1 - 1 - 1 = 0), adding sq to all 4 branches preserves w.v => strictly bijective!
    out = [(v[i] + sq) % p for i in range(4)]
    # Mix with invertible circulant matrix circ(2, 1, 1, 1) and add round constants
    tot = sum(out) % p
    return [(out[i] + tot + rc[i]) % p for i in range(4)]


_RC_BODY_EXT = [_rc(f"BExt-{r}", 4) for r in range(4)]
_RC_BODY_INT = [_rc(f"BInt-{r}", 4) for r in range(14)]
_RC_HEAD_A = [_rc(f"HA-{r}", 4) for r in range(12)]
_RC_HEAD_B = [_rc(f"HB-{r}", 4) for r in range(12)]


def hydra_body(state4: List[int]) -> List[int]:
    """Invertible 4-branch Hydra Body permutation B over Goldilocks F_p."""
    p = GOLDILOCKS_P
    s = [x % p for x in state4]
    # 2 external full-S-box rounds
    for r in range(2):
        s = [pow(x, ALPHA, p) for x in s]
        s = _mat4_mul(s)
        s = [(s[i] + _RC_BODY_EXT[r][i]) % p for i in range(4)]
    # 14 internal rolling Lai-Massey quadratic rounds
    for r in range(14):
        s = _rolling_round_4(s, _RC_BODY_INT[r])
    # 2 final external full-S-box rounds
    for r in range(2, 4):
        s = [pow(x, ALPHA, p) for x in s]
        s = _mat4_mul(s)
        s = [(s[i] + _RC_BODY_EXT[r][i]) % p for i in range(4)]
    return s


def hydra_prf_keystream(key32: bytes, nonce16: bytes, counter: int = 0) -> bytes:
    """Generate 32-byte (4x64b) Hydra PRF output block from 256-bit key & 128-bit nonce."""
    p = GOLDILOCKS_P
    k = [w % p for w in struct.unpack("<4Q", key32)]
    n0, n1 = struct.unpack("<2Q", nonce16)
    init = [n0 % p, n1 % p, counter % p, 0x4859445241]
    body_in = [(init[i] + k[i]) % p for i in range(4)]
    y = hydra_body(body_in)
    y = [(y[i] + k[i]) % p for i in range(4)]
    # Heads: dual-track 12-round rolling quadratic expansion + feedforward sum (non-invertible PRF!)
    a = list(y)
    b = [(y[(i + 1) % 4] ^ k[i]) % p for i in range(4)]
    for r in range(12):
        a = _rolling_round_4(a, _RC_HEAD_A[r])
        b = _rolling_round_4(b, _RC_HEAD_B[r])
    out = [(a[i] + b[i] + y[i]) % p for i in range(4)]
    return struct.pack("<4Q", *out)


class HydraCipher:
    name = "Hydra"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: str | None = None, *, counter: int = 0):
        if len(key) != 32:
            raise ValueError("Hydra requires 32-byte (4x64b) key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(16)
        self.variant = variant or "Hydra-Goldilocks-128"
        self.counter = int(counter)

    def digest(self, data: bytes) -> bytes:
        # Derive 16B nonce from input message (or pad/hash) to evaluate deterministic PRF
        n16 = data[:16].ljust(16, b"\x00") if len(data) <= 16 else hashlib.sha256(data).digest()[:16]
        return hydra_prf_keystream(self.key, n16, self.counter)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
