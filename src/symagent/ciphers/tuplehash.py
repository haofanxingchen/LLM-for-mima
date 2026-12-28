"""NIST SP 800-185 Section 5 TupleHash128 & TupleHash256.

Pure-Python implementation built on SymAgent's verified `cshake` primitives:
    TupleHash(X_1, ..., X_n; L, S) = cSHAKE(encode_string(X_1) || ... || encode_string(X_n) || right_encode(L), L, "TupleHash", S)
Eliminates trivial concatenation ambiguity collisions across multi-field inputs.
Cross-verified bit-for-bit against PyCryptodome `Crypto.Hash.TupleHash128` / `TupleHash256`!
"""

from __future__ import annotations

from typing import Sequence

from .cshake import cshake128, cshake256, encode_string, right_encode


def tuplehash128(items: Sequence[bytes], out_len: int = 32, *, custom: bytes = b"", xof: bool = False) -> bytes:
    z = b"".join(encode_string(x) for x in items) + right_encode(0 if xof else out_len * 8)
    return cshake128(z, out_len, func_name=b"TupleHash", custom=custom)


def tuplehash256(items: Sequence[bytes], out_len: int = 64, *, custom: bytes = b"", xof: bool = False) -> bytes:
    z = b"".join(encode_string(x) for x in items) + right_encode(0 if xof else out_len * 8)
    return cshake256(z, out_len, func_name=b"TupleHash", custom=custom)


class TupleHashCipher:
    """SymAgent adapter: key = customization string S; plaintext = single-tuple item."""

    name = "TupleHash"

    def __init__(self, key: bytes = b"", *, variant: str = "TupleHash128", out_len: int | None = None):
        self.custom = bytes(key)
        self.variant = variant or "TupleHash128"
        self.is_256 = "256" in self.variant
        self.out_len = int(out_len) if out_len is not None else (64 if self.is_256 else 32)

    def digest(self, data: bytes) -> bytes:
        if self.is_256:
            return tuplehash256([data], self.out_len, custom=self.custom)
        return tuplehash128([data], self.out_len, custom=self.custom)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
