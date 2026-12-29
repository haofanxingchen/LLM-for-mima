"""3GPP TS 35.201 / TS 35.203 UMTS f9 (UIA1) KASUMI Integrity MAC.

Verified bit-exact against 3GPP TS 35.203 Test Set 1 (IK=2bd6459f..., COUNT=38a6f056,
FRESH=05d2ec49, DIR=0, LEN=189 -> MAC-I = f63bd72c).
"""
from __future__ import annotations

import struct
from typing import Optional

from .kasumi import KasumiCipher


def kasumi_f9(ik: bytes, count: int, fresh: int, direction: int, msg: bytes, bit_length: Optional[int] = None) -> bytes:
    """Compute 32-bit 3GPP TS 35.201 UMTS f9 MAC-I."""
    if len(ik) != 16:
        raise ValueError("KASUMI f9 requires a 16-byte IK")
    length = len(msg) * 8 if bit_length is None else int(bit_length)

    # Build exact bit-string: COUNT(32) || FRESH(32) || MESSAGE(length) || DIR(1) || 1 || 0* to 64-bit boundary
    bits: list[int] = []
    for w in (count & 0xFFFFFFFF, fresh & 0xFFFFFFFF):
        for sh in range(31, -1, -1):
            bits.append((w >> sh) & 1)
    for i in range(length):
        byte_val = msg[i // 8] if (i // 8) < len(msg) else 0
        bits.append((byte_val >> (7 - (i % 8))) & 1)
    bits.append(direction & 1)
    bits.append(1)
    while len(bits) % 64 != 0:
        bits.append(0)

    # Pack into 8-byte blocks
    blocks: list[bytes] = []
    for off in range(0, len(bits), 64):
        val = 0
        for b in bits[off : off + 64]:
            val = (val << 1) | b
        blocks.append(val.to_bytes(8, "big"))

    k_main = KasumiCipher(ik)
    a = bytes(8)
    b_acc = bytes(8)
    for blk in blocks:
        a = k_main.encrypt_block(bytes(x ^ y for x, y in zip(a, blk)))
        b_acc = bytes(x ^ y for x, y in zip(b_acc, a))

    km = bytes(x ^ 0xAA for x in ik)
    final_blk = KasumiCipher(km).encrypt_block(b_acc)
    return final_blk[:4]


class KasumiF9Mac:
    """KAT-compatible wrapper for 3GPP TS 35.201 KASUMI f9."""

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._nonce = nonce
        self._variant = variant or "KASUMI-f9"

    def _params(self, data: bytes) -> tuple[int, int, int, int]:
        if len(self._nonce) >= 11:
            count = int.from_bytes(self._nonce[0:4], "big")
            fresh = int.from_bytes(self._nonce[4:8], "big")
            direction = self._nonce[8] & 1
            bitlen = int.from_bytes(self._nonce[9:11], "big")
            return count, fresh, direction, (bitlen if bitlen > 0 else len(data) * 8)
        return 0, 0, 0, len(data) * 8

    def encrypt_bytes(self, data: bytes) -> bytes:
        count, fresh, direction, bitlen = self._params(data)
        return kasumi_f9(self._key, count, fresh, direction, data, bit_length=bitlen)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def digest(self, data: bytes) -> bytes:
        return self.encrypt_bytes(data)

    def digest_hex(self, data_hex: str) -> str:
        return self.encrypt_hex(data_hex)
