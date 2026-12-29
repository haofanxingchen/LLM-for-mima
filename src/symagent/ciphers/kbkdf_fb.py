"""NIST SP 800-108 Rev. 1 Section 4.2 Feedback-Mode KBKDF (HMAC-SHA-256).

Chained key derivation: K(0) = IV, K(i) = HMAC-SHA-256(KI, K(i-1) || [i]_32 || Label || 0x00 || Context || [L]_32),
providing sequential chaining defense alongside SP 800-108 Counter and Double-Pipeline modes.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Optional


def kbkdf_feedback_hmac_sha256(
    ki: bytes,
    label: bytes,
    context: bytes,
    out_len: int = 32,
    iv: bytes = b"",
    *,
    use_counter: bool = True,
) -> bytes:
    if out_len <= 0:
        raise ValueError("KBKDF-Feedback output length must be positive")
    fixed_suffix = label + b"\x00" + context + struct.pack(">I", out_len * 8)
    n = (out_len + 31) // 32
    k_prev = bytes(iv)
    out = bytearray()
    for i in range(1, n + 1):
        ctr = struct.pack(">I", i) if use_counter else b""
        k_prev = hmac.new(ki, k_prev + ctr + fixed_suffix, hashlib.sha256).digest()
        out.extend(k_prev)
    return bytes(out[:out_len])


class KbkdfFeedbackCipher:
    name = "KBKDF-Feedback"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.iv = bytes(nonce)
        self.variant = variant or "SP800-108-FB-HMAC-SHA256"
        self.out_len = int(counter) if counter > 0 else 64

    def digest(self, data: bytes) -> bytes:
        return kbkdf_feedback_hmac_sha256(self.key, b"SYMAGENT-FB", data, out_len=self.out_len, iv=self.iv)

    def digest_hex(self, pt_hex: str) -> str:
        return self.digest(bytes.fromhex(pt_hex)).hex()

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.digest_hex(pt_hex)
