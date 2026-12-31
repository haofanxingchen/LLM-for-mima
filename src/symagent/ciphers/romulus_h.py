"""Reference implementation of Romulus-H v1.3 (NIST LWC Finalist, Guo et al., ToSC 2020).

256-bit lightweight hash function using the MDPH Hirose double-block-length
compression mode instantiated with Skinny-128-384+ (40 rounds, 128-bit block,
384-bit tweakey):
- 256-bit chaining value (H || G), 256-bit message block (M_L || M_R);
- Official NIST LWC v1.3 padding: pad to multiple of 32 bytes with zero bytes
  and final length byte (len(M) % 32);
- Hirose compression: H' = E_{G||M_L||M_R}(H) ^ H, G' = E_{G||M_L||M_R}(H ^ c0) ^ (H ^ c0),
  with domain separation flag 0x02 XORed into H[0] on the final compression block.
"""
from __future__ import annotations

from typing import Optional

from .romulus import skinny128_384_plus_encrypt


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _hirose_compress(h: bytes, g: bytes, m32: bytes, is_last: bool) -> tuple[bytes, bytes]:
    h_in = bytearray(h)
    if is_last:
        h_in[0] ^= 0x02
    h_b = bytes(h_in)
    h_c = bytearray(h_b)
    h_c[0] ^= 0x01
    h_cb = bytes(h_c)
    tk1 = g
    tk2 = m32[:16]
    tk3 = m32[16:32]
    h_next = _xor(skinny128_384_plus_encrypt(h_b, tk1, tk2, tk3), h_b)
    g_next = _xor(skinny128_384_plus_encrypt(h_cb, tk1, tk2, tk3), h_cb)
    return h_next, g_next


def romulus_h_digest(message: bytes) -> bytes:
    """Compute the 32-byte (256-bit) Romulus-H v1.3 digest."""
    rem = len(message) % 32
    padded = message + bytes(31 - rem) + bytes([rem])
    h = bytes(16)
    g = bytes(16)
    n_blocks = len(padded) // 32
    for idx in range(n_blocks):
        blk = padded[idx * 32 : (idx + 1) * 32]
        h, g = _hirose_compress(h, g, blk, is_last=(idx == n_blocks - 1))
    return h + g


class RomulusHHash:
    """Romulus-H 256-bit Skinny-128-384+ MDPH hash function (NIST LWC Finalist)."""

    digest_bytes = 32
    block_bytes = 32
    rounds = 40

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "Romulus-H"

    def digest(self, data: bytes) -> bytes:
        return romulus_h_digest(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def hexdigest(self, data: bytes) -> str:
        return romulus_h_digest(data).hex()


__all__ = ["RomulusHHash", "romulus_h_digest"]
