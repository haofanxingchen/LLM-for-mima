"""NIST SP 800-38G FF3 / FF3-1 Format-Preserving Encryption (DEPRECATED Feb 2025 — Comparative Baseline).

Implements the exact 8-round Feistel AES-FF3-1 (56-bit tweak) and legacy FF3 (64-bit tweak)
specification using byte-reversed AES key & block convention. Provided strictly as an academic
cryptanalysis baseline to compare against NIST SP 800-38G Rev.1 AES-FF1.
"""
from __future__ import annotations

from typing import Optional

from .aes import AesCipher

_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def _num_radix_rev(s: str, radix: int) -> int:
    val = 0
    for ch in reversed(s):
        val = val * radix + _ALPHABET.index(ch.lower())
    return val


def _str_radix_rev(x: int, radix: int, m: int) -> str:
    chars = []
    for _ in range(m):
        x, rem = divmod(x, radix)
        chars.append(_ALPHABET[rem])
    return "".join(chars)


def _split_tweak(tweak: bytes) -> tuple[bytes, bytes]:
    if len(tweak) == 7:
        # FF3-1 56-bit tweak -> 28-bit TL||0^4, 28-bit TR||0^4
        tl = bytes([tweak[0], tweak[1], tweak[2], tweak[3] & 0xF0])
        tr = bytes([tweak[4], tweak[5], tweak[6], (tweak[3] & 0x0F) << 4])
        return tl, tr
    if len(tweak) == 8:
        return tweak[:4], tweak[4:]
    raise ValueError("FF3-1 requires a 7-byte tweak (or 8-byte legacy FF3 tweak)")


def ff3_1_encrypt_str(key: bytes, tweak: bytes, x: str, radix: int = 10) -> str:
    n = len(x)
    u = (n + 1) // 2
    v = n - u
    a, b = x[:u], x[u:]
    tl, tr = _split_tweak(tweak)
    aes_rev = AesCipher(key[::-1])
    for i in range(8):
        if i % 2 == 0:
            m, w = u, tr
        else:
            m, w = v, tl
        w_xor = int.from_bytes(w, "big") ^ i
        p = w_xor.to_bytes(4, "big") + _num_radix_rev(b, radix).to_bytes(12, "big")
        s_rev = aes_rev.encrypt_block(p[::-1])[::-1]
        y = int.from_bytes(s_rev, "big")
        c = (_num_radix_rev(a, radix) + y) % (radix ** m)
        a, b = b, _str_radix_rev(c, radix, m)
    return a + b


def ff3_1_decrypt_str(key: bytes, tweak: bytes, y_str: str, radix: int = 10) -> str:
    n = len(y_str)
    u = (n + 1) // 2
    v = n - u
    a, b = y_str[:u], y_str[u:]
    tl, tr = _split_tweak(tweak)
    aes_rev = AesCipher(key[::-1])
    for i in range(7, -1, -1):
        if i % 2 == 0:
            m, w = u, tr
        else:
            m, w = v, tl
        w_xor = int.from_bytes(w, "big") ^ i
        p = w_xor.to_bytes(4, "big") + _num_radix_rev(a, radix).to_bytes(12, "big")
        s_rev = aes_rev.encrypt_block(p[::-1])[::-1]
        y = int.from_bytes(s_rev, "big")
        c = (_num_radix_rev(b, radix) - y) % (radix ** m)
        b, a = a, _str_radix_rev(c, radix, m)
    return a + b


class AesFf3_1Cipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._tweak = nonce if len(nonce) in (7, 8) else bytes(7)
        self._variant = variant or "AES-128-FF3-1-Radix10"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return ff3_1_encrypt_str(self._key, self._tweak, data.decode("ascii"), radix=10).encode("ascii")

    def decrypt_bytes(self, data: bytes) -> bytes:
        return ff3_1_decrypt_str(self._key, self._tweak, data.decode("ascii"), radix=10).encode("ascii")

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
