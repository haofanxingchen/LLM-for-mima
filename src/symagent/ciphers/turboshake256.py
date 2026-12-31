"""Reference implementation of TurboSHAKE256 (IRTF CFRG RFC 9861).

Post-quantum 256-bit security extendable-output function (XOF) instantiated with
12-round Keccak-p[1600, 12], rate r = 1088 bits (136 bytes), capacity c = 512 bits,
and default domain separation byte D = 0x1F.
"""
from __future__ import annotations

from typing import Optional

from .turboshake import turboshake


class TurboShake256Hash:
    """IRTF RFC 9861 TurboSHAKE256 XOF (c=512, default 64-byte output)."""

    digest_bytes = 64

    def __init__(self, key: bytes = b"", nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        self.variant = variant or "TurboSHAKE256"
        self.out_len = 64
        self.domain_sep = 0x1F

    def digest(self, data: bytes, out_len: Optional[int] = None) -> bytes:
        return turboshake(
            data,
            capacity_bits=512,
            domain_sep=self.domain_sep,
            out_len=self.out_len if out_len is None else int(out_len),
        )

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()


__all__ = ["TurboShake256Hash"]
