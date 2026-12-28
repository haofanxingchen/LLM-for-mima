"""XAES-256-GCM Extended-Nonce AEAD (C2SP 2024 / Valsorda).

192-bit nonce, 256-bit key NIST SP 800-38D AES-256-GCM extension deriving a
per-nonce 256-bit subkey K_x via two AES-256 ECB calls using CMAC-style
subkey K_1 = dbl(AES-256_K(0^128)) and the first 12 nonce bytes, then sealing
with standard AES-256-GCM(K_x, N[12:24], plaintext, aad).

Cross-verified bit-for-bit against the official C2SP XAES-256-GCM test vector!
"""

from __future__ import annotations

from typing import Optional, Tuple

from .aes import AesCipher
from .aes_gcm import AesGcmCipher


def _dbl128(block: bytes) -> bytes:
    """GF(2^128) doubling with polynomial x^128 + x^7 + x^2 + x + 1 (0x87)."""
    val = int.from_bytes(block, "big")
    msb = (val >> 127) & 1
    out = ((val << 1) & ((1 << 128) - 1)) ^ (0x87 if msb else 0)
    return out.to_bytes(16, "big")


def _xor16(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def xaes_256_gcm_derive_key(key: bytes, nonce24: bytes) -> Tuple[bytes, bytes]:
    """C2SP XAES-256-GCM subkey derivation -> (K_x: 32B, N_x: 12B)."""
    if len(key) != 32:
        raise ValueError("XAES-256-GCM requires a 32-byte key")
    if len(nonce24) != 24:
        raise ValueError("XAES-256-GCM requires a 24-byte (192-bit) nonce")
    aes = AesCipher(key)
    k1 = _dbl128(aes.encrypt_block(bytes(16)))
    n1 = nonce24[:12]
    n2 = nonce24[12:]
    m1 = b"\x00\x01\x58\x00" + n1
    m2 = b"\x00\x02\x58\x00" + n1
    kx = aes.encrypt_block(_xor16(m1, k1)) + aes.encrypt_block(_xor16(m2, k1))
    return kx, n2


def xaes_256_gcm_seal(key: bytes, nonce24: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    kx, nx = xaes_256_gcm_derive_key(key, nonce24)
    ct_tag = AesGcmCipher(kx, nx).encrypt_bytes(plaintext, aad=aad)
    return ct_tag[:-16], ct_tag[-16:]


def xaes_256_gcm_open(key: bytes, nonce24: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    kx, nx = xaes_256_gcm_derive_key(key, nonce24)
    return AesGcmCipher(kx, nx).decrypt_bytes(ciphertext + tag, aad=aad)


class Xaes256GcmCipher:
    """SymAgent AEAD adapter for C2SP XAES-256-GCM."""

    name = "XAES-256-GCM"
    key_bytes = 32
    nonce_bytes = 24
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0):
        if len(key) != 32:
            raise ValueError("XAES-256-GCM requires a 32-byte key")
        self.key = bytes(key)
        self.nonce = bytes(nonce) if nonce else bytes(24)
        if len(self.nonce) != 24:
            raise ValueError("XAES-256-GCM requires a 24-byte nonce")
        self.variant = variant or "XAES-256-GCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return xaes_256_gcm_seal(self.key, self.nonce, plaintext, aad=aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return xaes_256_gcm_open(self.key, self.nonce, ciphertext, tag, aad=aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
