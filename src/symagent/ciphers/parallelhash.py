"""NIST SP 800-185 Section 6 ParallelHash128 & ParallelHash256.

Pure-Python implementation built on SymAgent's verified `cshake` primitives:
Splits message X into B-byte chunks, hashes each chunk independently with
cSHAKE(chunk, 32/64, "", ""), then absorbs:
    left_encode(B) || H(chunk_0) || ... || H(chunk_{n-1}) || right_encode(n) || right_encode(L)
into cSHAKE(..., L, "ParallelHash", S). Completes 4/4 NIST SP 800-185 derived functions!
"""

from __future__ import annotations

from .cshake import cshake128, cshake256, left_encode, right_encode


def parallelhash128(data: bytes, block_size: int = 8, out_len: int = 32, *, custom: bytes = b"", xof: bool = False) -> bytes:
    if block_size < 1:
        raise ValueError("ParallelHash block_size B must be >= 1")
    n = (len(data) + block_size - 1) // block_size
    parts = [left_encode(block_size)]
    for i in range(n):
        chunk = data[i * block_size : (i + 1) * block_size]
        parts.append(cshake128(chunk, 32, func_name=b"", custom=b""))
    parts.append(right_encode(n))
    parts.append(right_encode(0 if xof else out_len * 8))
    return cshake128(b"".join(parts), out_len, func_name=b"ParallelHash", custom=custom)


def parallelhash256(data: bytes, block_size: int = 8, out_len: int = 64, *, custom: bytes = b"", xof: bool = False) -> bytes:
    if block_size < 1:
        raise ValueError("ParallelHash block_size B must be >= 1")
    n = (len(data) + block_size - 1) // block_size
    parts = [left_encode(block_size)]
    for i in range(n):
        chunk = data[i * block_size : (i + 1) * block_size]
        parts.append(cshake256(chunk, 64, func_name=b"", custom=b""))
    parts.append(right_encode(n))
    parts.append(right_encode(0 if xof else out_len * 8))
    return cshake256(b"".join(parts), out_len, func_name=b"ParallelHash", custom=custom)


class ParallelHashCipher:
    """SymAgent adapter: key = customization string S; block_size B = 8 (NIST SP 800-185 test default)."""

    name = "ParallelHash"

    def __init__(self, key: bytes = b"", *, variant: str = "ParallelHash128", block_size: int = 8, out_len: int | None = None):
        self.custom = bytes(key)
        self.variant = variant or "ParallelHash128"
        self.block_size = int(block_size)
        self.is_256 = "256" in self.variant
        self.out_len = int(out_len) if out_len is not None else (64 if self.is_256 else 32)

    def digest(self, data: bytes) -> bytes:
        if self.is_256:
            return parallelhash256(data, self.block_size, self.out_len, custom=self.custom)
        return parallelhash128(data, self.block_size, self.out_len, custom=self.custom)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
