"""KangarooTwelve (KT128 / KT256, IETF RFC 9861) tree-hashing XOF.

Built on top of 12-round TurboSHAKE128 / TurboSHAKE256 with 8 KiB chunked
tree hashing and customization string support.
"""

from __future__ import annotations

from typing import Optional

from .turboshake import turboshake

CHUNK_SIZE = 8192


def _right_encode(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    buf = bytearray()
    while n > 0:
        buf.append(n & 0xFF)
        n >>= 8
    buf.reverse()
    buf.append(len(buf))
    return bytes(buf)


def kangarootwelve(data: bytes, customization: bytes = b"", *, out_len: int = 32, capacity_bits: int = 256) -> bytes:
    """Compute KangarooTwelve (KT128 when capacity=256, KT256 when capacity=512)."""
    s = data + customization + _right_encode(len(customization))
    if len(s) <= CHUNK_SIZE:
        return turboshake(s, capacity_bits=capacity_bits, domain_sep=0x07, out_len=out_len)
    cv_len = capacity_bits // 8
    n_chunks = (len(s) + CHUNK_SIZE - 1) // CHUNK_SIZE
    head = s[:CHUNK_SIZE]
    body = bytearray(head)
    body.extend(b"\x03\x00\x00\x00\x00\x00\x00\x00")
    for i in range(1, n_chunks):
        chunk = s[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
        cv = turboshake(chunk, capacity_bits=capacity_bits, domain_sep=0x0B, out_len=cv_len)
        body.extend(cv)
    body.extend(_right_encode(n_chunks - 1))
    body.extend(b"\xFF\xFF")
    return turboshake(bytes(body), capacity_bits=capacity_bits, domain_sep=0x06, out_len=out_len)


class KangarooTwelveHash:
    """KangarooTwelve (KT128 / KT256) wrapper compatible with SymAgent KAT verifier."""

    def __init__(
        self,
        key: bytes = b"",
        nonce: bytes = b"",
        variant: Optional[str] = None,
        counter: int = 0,
    ):
        v = (variant or "KT128").upper()
        self.variant = variant or "KT128"
        self.capacity_bits = 512 if "256" in v else 256
        self.out_len = 64 if "256" in v else 32

    def digest(self, data: bytes, customization: bytes = b"", out_len: Optional[int] = None) -> bytes:
        return kangarootwelve(
            data,
            customization=customization,
            out_len=out_len or self.out_len,
            capacity_bits=self.capacity_bits,
        )

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
