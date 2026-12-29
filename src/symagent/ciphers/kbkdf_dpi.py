"""NIST SP 800-108 Rev. 1 Section 4.3 Double-Pipeline Iteration Mode KBKDF (HMAC-SHA-256).

Two-pipeline key derivation:
  A(0) = FixedInput,  A(i) = HMAC-SHA-256(KI, A(i-1))
  K(i) = HMAC-SHA-256(KI, A(i) || [i]_32 || FixedInput)
Separates state chaining (A-pipeline) from output generation (K-pipeline),
completing 3/3 NIST SP 800-108 Rev. 1 KBKDF modes alongside Counter and Feedback.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional


def kbkdf_double_pipeline_hmac_sha256(
    ki: bytes,
    label: bytes,
    context: bytes,
    out_len: int = 64,
    *,
    use_counter: bool = True,
) -> bytes:
    if out_len <= 0:
        raise ValueError("KBKDF-DPI output length must be positive")
    fixed = label + b"\x00" + context + struct.pack(">I", out_len * 8)
    n = (out_len + 31) // 32
    a_prev = fixed
    out = bytearray()
    for i in range(1, n + 1):
        a_prev = hmac.new(ki, a_prev, hashlib.sha256).digest()
        ctr = struct.pack(">I", i) if use_counter else b""
        k_i = hmac.new(ki, a_prev + ctr + fixed, hashlib.sha256).digest()
        out.extend(k_i)
    return bytes(out[:out_len])


class KbkdfDoublePipelineCipher:
    name = "KBKDF-DPI"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.variant = variant or "SP800-108-DPI-HMAC-SHA256"
        self.out_len = int(counter) if counter > 0 else 64

    def digest(self, data: bytes) -> bytes:
        return kbkdf_double_pipeline_hmac_sha256(self.key, b"SYMAGENT-DPI", data, out_len=self.out_len)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
