"""GMiMC-erf arithmetization-oriented Feistel permutation (Albrecht et al., ESORICS 2019).

Expanding-Round-Function Generalized Feistel Network over F_p (Goldilocks prime
p = 2^64 - 2^32 + 1, t = 4 branches, d = 7, 64 rounds):
- Forward round: mask = (x[0] + c_r)^d mod p; x[i] <- (x[i] + mask) mod p for i=1..t-1;
  cyclic shift left by 1 branch.
- Exact algebraic invertibility (encrypt & decrypt roundtrip) + landmark target
  of higher-order differential / algebraic attacks (Beyne et al., CRYPTO 2020).
"""
from __future__ import annotations

import hashlib
import struct
from typing import List, Optional

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1


def _build_rc(rounds: int, p: int) -> List[int]:
    out = []
    for r in range(rounds):
        h = hashlib.sha256(f"GMiMC-erf-GL64-r{r}".encode()).digest()
        out.append(int.from_bytes(h[:8], "little") % p)
    return out


_RC64 = _build_rc(64, GOLDILOCKS_P)


def gmimc_erf_permute(state: List[int], *, p: int = GOLDILOCKS_P, d: int = 7,
                      rounds: int = 64, inverse: bool = False) -> List[int]:
    t = len(state)
    rcs = _RC64 if (rounds == 64 and p == GOLDILOCKS_P) else _build_rc(rounds, p)
    s = [x % p for x in state]
    if not inverse:
        for r in range(rounds):
            mask = pow((s[0] + rcs[r]) % p, d, p)
            nxt = [(s[i] + mask) % p for i in range(1, t)] + [s[0]]
            s = nxt
        return s
    for r in range(rounds - 1, -1, -1):
        x0 = s[-1]
        mask = pow((x0 + rcs[r]) % p, d, p)
        prev = [x0] + [(s[i] - mask) % p for i in range(t - 1)]
        s = prev
    return s


class GmimcCipher:
    """GMiMC-erf-Goldilocks (t=4, d=7, 64 rounds) invertible Feistel permutation."""

    block_bytes = 32  # 4 x 64-bit Goldilocks elements

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None,
                 rounds: int = 64, counter: int = 0):
        self.variant = variant or "GMiMC-erf-t4"
        self.p = GOLDILOCKS_P
        self.d = 7
        self.rounds = rounds
        self.key = key
        # Optional key whitening if key is supplied
        if len(key) >= 32:
            self._kw = [w % self.p for w in struct.unpack("<4Q", key[:32])]
        else:
            self._kw = [0, 0, 0, 0]

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("GMiMC-erf-t4 block must be 32 bytes")
        st = [(w + k) % self.p for w, k in zip(struct.unpack("<4Q", block), self._kw)]
        out = gmimc_erf_permute(st, p=self.p, d=self.d, rounds=self.rounds, inverse=False)
        out = [(w + k) % self.p for w, k in zip(out, self._kw)]
        return struct.pack("<4Q", *out)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 32:
            raise ValueError("GMiMC-erf-t4 block must be 32 bytes")
        st = [(w - k) % self.p for w, k in zip(struct.unpack("<4Q", block), self._kw)]
        out = gmimc_erf_permute(st, p=self.p, d=self.d, rounds=self.rounds, inverse=True)
        out = [(w - k) % self.p for w, k in zip(out, self._kw)]
        return struct.pack("<4Q", *out)

    def digest_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)[:32].ljust(32, b"\x00")
        return self.encrypt_block(raw).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        raw = bytes.fromhex(pt_hex)
        return b"".join(self.encrypt_block(raw[i : i + 32]) for i in range(0, len(raw), 32)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        raw = bytes.fromhex(ct_hex)
        return b"".join(self.decrypt_block(raw[i : i + 32]) for i in range(0, len(raw), 32)).hex()
