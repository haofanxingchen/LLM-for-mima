"""Reference implementation of ChiChi (Belkheyar, Daemen, Dobraunig, Ghosh & Rasoolzadeh, EUROCRYPT 2025).

Companion ultra-low-latency 64-bit keyed PRF & stream-oriented quadratic chi construction
(128-bit key, 64-bit nonce/input, 8 rounds):
- Operates on a 128-bit internal state partitioned into four 32-bit quadratic chi lanes
  (using exact bijective chi32_fwd from ChiLow);
- Each round applies quadratic chi32, cross-lane linear theta diffusion, and round constants;
- Final feed-forward XOR between left and right 64-bit halves produces a 64-bit PRF mask
  (used as keystream/PRF block XOR for exact reversible stream encryption/decryption).
"""
from __future__ import annotations

from typing import List, Optional

from .chilow import M32, _lin32, _rol32, chi32_fwd

_RCON = (
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
)


def _chichi_perm(state: List[int], rounds: int = 8) -> List[int]:
    s = [w & M32 for w in state]
    for r in range(rounds):
        # Quadratic chi layer across all 4 lanes
        s = [chi32_fwd(w) for w in s]
        # Cross-lane theta parity diffusion
        p = s[0] ^ s[1] ^ s[2] ^ s[3]
        e = _rol32(p, 7) ^ _rol32(p, 19)
        s = [_lin32(s[i] ^ e) for i in range(4)]
        # Lane rotation & round constant injection
        s = [s[1] ^ _RCON[r], _rol32(s[2], 11), s[3], _rol32(s[0], 5)]
    return s


class ChiChiPrfCipher:
    """ChiChi 64-bit ultra-low-latency PRF / stream cipher (16B key, 8B nonce, 8B PRF block)."""

    block_bytes = 8
    key_bytes = 16
    nonce_bytes = 8
    rounds = 8

    def __init__(self, key: bytes, nonce: bytes = bytes(8), variant: Optional[str] = None, counter: int = 0):
        self.key = (bytes(key) + bytes(16))[:16]
        self.nonce = (bytes(nonce) + bytes(8))[:8]
        self.variant = variant or "ChiChi-64"
        self.counter = int(counter)

    def eval_prf(self, input8: Optional[bytes] = None) -> bytes:
        """Evaluate the 64-bit keyed PRF output on an 8-byte input (defaults to nonce)."""
        inp = self.nonce if input8 is None else (bytes(input8) + bytes(8))[:8]
        k = [int.from_bytes(self.key[4 * i : 4 * i + 4], "big") for i in range(4)]
        n0 = int.from_bytes(inp[:4], "big")
        n1 = int.from_bytes(inp[4:8], "big")
        init = [k[0] ^ n0, k[1] ^ n1, k[2] ^ self.counter, k[3] ^ 0x5A5A3C3C]
        out = _chichi_perm(init, self.rounds)
        # Feed-forward dual-half XOR PRF (sum of halves prevents inversion from output)
        y0 = (out[0] ^ out[2] ^ k[0]) & M32
        y1 = (out[1] ^ out[3] ^ k[1]) & M32
        return y0.to_bytes(4, "big") + y1.to_bytes(4, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt/decrypt an 8-byte block by XORing with the 64-bit ChiChi PRF mask."""
        mask = self.eval_prf()
        if len(block) != 8:
            raise ValueError("ChiChi-64 block must be 8 bytes (64 bits)")
        return bytes(a ^ b for a, b in zip(block, mask))

    def decrypt_block(self, block: bytes) -> bytes:
        return self.encrypt_block(block)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()


__all__ = ["ChiChiPrfCipher"]
