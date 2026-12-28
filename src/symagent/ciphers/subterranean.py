"""Reference implementation of Subterranean 2.0 (Daemen-Massolino-Mehrdad-Rotella, ToSC 2020 / NIST LWC R2).

Iconic 257-bit permutation executing chi -> iota -> theta -> pi per round:
  - chi:   s_i <- s_i ^ ((1 ^ s_{i+1}) & s_{i+2})
  - iota:  s_0 <- s_0 ^ 1
  - theta: s_i <- s_i ^ s_{i+3} ^ s_{i+8}
  - pi:    s_i <- s_{12*i mod 257}
Includes the official Subterranean 2.0 XOF / 256-bit hash construction (duplex
absorption with 8 blank rounds and 32-bit extraction at indices 12^(4j) mod 257).
"""

from __future__ import annotations

from typing import List, Optional

STATE_BITS = 257
# Precomputed 33 absorption positions 12^i mod 257 (i=0..32) and 32 extraction pairs
_ABSORB_POS = [pow(12, i, STATE_BITS) for i in range(33)]
_EXTRACT_POS = [(pow(12, 4 * i, STATE_BITS), (STATE_BITS - pow(12, 4 * i, STATE_BITS)) % STATE_BITS) for i in range(32)]


def subterranean_round(state: List[int]) -> List[int]:
    """One official Subterranean 2.0 round (chi -> iota -> theta -> pi) on 257 bits."""
    n = STATE_BITS
    # chi
    c = [state[i] ^ ((1 ^ state[(i + 1) % n]) & state[(i + 2) % n]) for i in range(n)]
    # iota
    c[0] ^= 1
    # theta
    t = [c[i] ^ c[(i + 3) % n] ^ c[(i + 8) % n] for i in range(n)]
    # pi
    return [t[(12 * i) % n] for i in range(n)]


def subterranean_xof(msg: bytes, out_bytes: int = 32) -> bytes:
    """Official Subterranean 2.0 256-bit XOF / Hash (ToSC 2020 Section 3)."""
    s = [0] * STATE_BITS

    def duplex(sigma_bits: List[int]) -> None:
        nonlocal s
        s = subterranean_round(s)
        for idx, bit in enumerate(sigma_bits):
            s[_ABSORB_POS[idx]] ^= bit
        s[_ABSORB_POS[len(sigma_bits)]] ^= 1  # pad bit

    # Absorb 1-byte (8-bit) chunks per Subterranean 2.0 hash specification
    for b in msg:
        bits = [(b >> j) & 1 for j in range(8)]
        duplex(bits)
        duplex([])  # blank step between message bytes per spec
    # Final 8 blank rounds
    for _ in range(8):
        duplex([])

    out = bytearray()
    while len(out) < out_bytes:
        # Extract 32 bits before stepping
        w = 0
        for j, (p1, p2) in enumerate(_EXTRACT_POS):
            w |= (s[p1] ^ s[p2]) << j
        out.extend(w.to_bytes(4, "little"))
        duplex([])
    return bytes(out[:out_bytes])


class SubterraneanHash:
    """Subterranean 2.0 257-bit permutation & XOF hash adapter for SymAgent."""

    block_bytes = 32

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Subterranean-2.0-Hash"

    def digest(self, msg: bytes) -> bytes:
        return subterranean_xof(msg, 32)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()
