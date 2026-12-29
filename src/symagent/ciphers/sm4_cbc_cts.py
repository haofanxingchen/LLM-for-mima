"""GB/T 17964-2021 / NIST CBC-CS3 SM4-128-CBC Ciphertext Stealing (CTS)."""
from __future__ import annotations

from typing import Optional

from .sm4 import Sm4Cipher


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def sm4_cbc_cts_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-CBC-CTS requires a 16-byte IV")
    n = len(plaintext)
    if n < 16:
        raise ValueError("SM4-CBC-CTS requires plaintext length >= 16 bytes")
    sm4 = Sm4Cipher(key)
    if n == 16:
        return sm4.encrypt_block(_xor(plaintext, iv))
    rem = n % 16
    if rem == 0:
        blocks = [plaintext[i : i + 16] for i in range(0, n, 16)]
        prev = iv
        cts = []
        for blk in blocks:
            c = sm4.encrypt_block(_xor(blk, prev))
            cts.append(c)
            prev = c
        cts[-2], cts[-1] = cts[-1], cts[-2]
        return b"".join(cts)
    full_count = (n - rem) // 16
    prev = iv
    out = bytearray()
    for i in range(full_count - 1):
        prev = sm4.encrypt_block(_xor(plaintext[i * 16 : (i + 1) * 16], prev))
        out.extend(prev)
    penult_pt = plaintext[(full_count - 1) * 16 : full_count * 16]
    last_pt = plaintext[full_count * 16 :]
    e_penult = sm4.encrypt_block(_xor(penult_pt, prev))
    e_last = sm4.encrypt_block(_xor(last_pt + bytes(16 - rem), e_penult))
    out.extend(e_last)
    out.extend(e_penult[:rem])
    return bytes(out)


def sm4_cbc_cts_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SM4-CBC-CTS requires a 16-byte IV")
    n = len(ciphertext)
    if n < 16:
        raise ValueError("SM4-CBC-CTS requires ciphertext length >= 16 bytes")
    sm4 = Sm4Cipher(key)
    if n == 16:
        return _xor(sm4.decrypt_block(ciphertext), iv)
    rem = n % 16
    if rem == 0:
        blocks = [ciphertext[i : i + 16] for i in range(0, n, 16)]
        blocks[-2], blocks[-1] = blocks[-1], blocks[-2]
        prev = iv
        out = bytearray()
        for c in blocks:
            out.extend(_xor(sm4.decrypt_block(c), prev))
            prev = c
        return bytes(out)
    full_count = (n - rem) // 16
    prev = iv
    out = bytearray()
    for i in range(full_count - 1):
        c = ciphertext[i * 16 : (i + 1) * 16]
        out.extend(_xor(sm4.decrypt_block(c), prev))
        prev = c
    c_penult = ciphertext[(full_count - 1) * 16 : full_count * 16]
    c_last = ciphertext[full_count * 16 :]
    d_penult = sm4.decrypt_block(c_penult)
    e_penult_full = c_last + d_penult[rem:]
    p_last = _xor(d_penult[:rem], c_last)
    p_penult = _xor(sm4.decrypt_block(e_penult_full), prev)
    out.extend(p_penult)
    out.extend(p_last)
    return bytes(out)


class Sm4CbcCtsCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 16 else bytes(16)
        self._variant = variant or "SM4-128-CBC-CS3"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return sm4_cbc_cts_encrypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return sm4_cbc_cts_decrypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
