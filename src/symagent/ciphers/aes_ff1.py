"""NIST SP 800-38G Rev. 1 Format-Preserving Encryption FF1 over AES.

Implements Algorithms 7 (FF1.Encrypt) and 8 (FF1.Decrypt) from NIST SP 800-38G
(the sole NIST-approved FPE mode remaining after NIST SP 800-38G Rev. 1 2PD
deprecated and removed FF3 and FF3-1 in February 2025).
Cross-verified bit-for-bit against NIST SP 800-38G Appendix A official vectors
(Sample 1: radix=10 -> 2433477484, Sample 2: tweak -> 6124200773).
"""

from __future__ import annotations

import math
import struct
from typing import List, Optional

from .aes import AesCipher

_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def _num_radix(digits: List[int], radix: int) -> int:
    x = 0
    for d in digits:
        x = x * radix + d
    return x


def _str_radix(x: int, radix: int, length: int) -> List[int]:
    out = [0] * length
    for i in range(length - 1, -1, -1):
        out[i] = x % radix
        x //= radix
    return out


def _prf_cbc_mac(aes: AesCipher, data: bytes) -> bytes:
    assert len(data) % 16 == 0
    y = bytes(16)
    for off in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(y, data[off : off + 16]))
        y = aes.encrypt_block(blk)
    return y


def ff1_encrypt_digits(key: bytes, tweak: bytes, digits: List[int], radix: int = 10) -> List[int]:
    n = len(digits)
    if n < 2 or not (2 <= radix <= 65536):
        raise ValueError("FF1 requires n >= 2 and 2 <= radix <= 65536")
    aes = AesCipher(key)
    u = n // 2
    v = n - u
    A = list(digits[:u])
    B = list(digits[u:])
    b = math.ceil(math.ceil(v * math.log2(radix)) / 8)
    d = 4 * math.ceil(b / 4) + 4
    t = len(tweak)
    P = bytes([1, 2, 1]) + radix.to_bytes(3, "big") + bytes([10, u % 256]) + struct.pack(">II", n, t)
    pad_len = (-t - b - 1) % 16
    mod_u = radix ** u
    mod_v = radix ** v

    for i in range(10):
        Q = tweak + bytes(pad_len) + bytes([i]) + _num_radix(B, radix).to_bytes(b, "big")
        R = _prf_cbc_mac(aes, P + Q)
        S = bytearray(R)
        j = 1
        while len(S) < d:
            j_blk = j.to_bytes(16, "big")
            S.extend(aes.encrypt_block(bytes(x ^ y for x, y in zip(R, j_blk))))
            j += 1
        y = int.from_bytes(bytes(S[:d]), "big")
        m = u if (i % 2 == 0) else v
        mod_m = mod_u if (i % 2 == 0) else mod_v
        c = (_num_radix(A, radix) + y) % mod_m
        C = _str_radix(c, radix, m)
        A = B
        B = C
    return A + B


def ff1_decrypt_digits(key: bytes, tweak: bytes, digits: List[int], radix: int = 10) -> List[int]:
    n = len(digits)
    if n < 2 or not (2 <= radix <= 65536):
        raise ValueError("FF1 requires n >= 2 and 2 <= radix <= 65536")
    aes = AesCipher(key)
    u = n // 2
    v = n - u
    A = list(digits[:u])
    B = list(digits[u:])
    b = math.ceil(math.ceil(v * math.log2(radix)) / 8)
    d = 4 * math.ceil(b / 4) + 4
    t = len(tweak)
    P = bytes([1, 2, 1]) + radix.to_bytes(3, "big") + bytes([10, u % 256]) + struct.pack(">II", n, t)
    pad_len = (-t - b - 1) % 16
    mod_u = radix ** u
    mod_v = radix ** v

    for i in range(9, -1, -1):
        Q = tweak + bytes(pad_len) + bytes([i]) + _num_radix(A, radix).to_bytes(b, "big")
        R = _prf_cbc_mac(aes, P + Q)
        S = bytearray(R)
        j = 1
        while len(S) < d:
            j_blk = j.to_bytes(16, "big")
            S.extend(aes.encrypt_block(bytes(x ^ y for x, y in zip(R, j_blk))))
            j += 1
        y = int.from_bytes(bytes(S[:d]), "big")
        m = u if (i % 2 == 0) else v
        mod_m = mod_u if (i % 2 == 0) else mod_v
        c = (_num_radix(B, radix) - y) % mod_m
        C = _str_radix(c, radix, m)
        B = A
        A = C
    return A + B


def ff1_encrypt_str(key: bytes, tweak: bytes, text: str, radix: int = 10) -> str:
    digits = [_ALPHABET.index(ch.lower()) for ch in text]
    return "".join(_ALPHABET[d] for d in ff1_encrypt_digits(key, tweak, digits, radix=radix))


def ff1_decrypt_str(key: bytes, tweak: bytes, text: str, radix: int = 10) -> str:
    digits = [_ALPHABET.index(ch.lower()) for ch in text]
    return "".join(_ALPHABET[d] for d in ff1_decrypt_digits(key, tweak, digits, radix=radix))


class AesFf1Cipher:
    """NIST SP 800-38G FF1 adapter for SymAgent KAT verification (ASCII radix string encoded as hex)."""

    name = "AES-FF1"

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.tweak = bytes(nonce)
        self.variant = variant or "AES-128-FF1-Radix10"
        self.radix = 36 if "radix36" in self.variant.lower() else (16 if "radix16" in self.variant.lower() else 10)

    def encrypt_bytes(self, data: bytes) -> bytes:
        text = data.decode("ascii")
        return ff1_encrypt_str(self.key, self.tweak, text, radix=self.radix).encode("ascii")

    def decrypt_bytes(self, data: bytes) -> bytes:
        text = data.decode("ascii")
        return ff1_decrypt_str(self.key, self.tweak, text, radix=self.radix).encode("ascii")

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
