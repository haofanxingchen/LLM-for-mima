"""AES-EAX (Bellare-Rogaway-Wagner FSE 2004 / ISO/IEC 19772) Authenticated Encryption.

Pure-Python reference implementation built directly atop SymAgent's verified
AES block cipher (CTR encryption + OMAC^0/OMAC^1/OMAC^2 tag authentication).
Cross-verified bit-for-bit against Bellare-Rogaway-Wagner Appendix G KATs and
PyCryptodome `AES.MODE_EAX`.
"""

from __future__ import annotations

from typing import Tuple

from .aes import AesCipher
from .aes_cmac import aes_cmac


def _omac_t(key: bytes, tag_byte: int, msg: bytes) -> bytes:
    """OMAC^t_K(M) = CMAC_K( [t]_128 || M )."""
    prefix = bytes(15) + bytes([tag_byte & 0xFF])
    return aes_cmac(key, prefix + msg)


def _aes_ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    aes = AesCipher(key)
    ctr = int.from_bytes(iv, "big")
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = aes.encrypt_block(ctr.to_bytes(16, "big"))
        blk = data[off : off + 16]
        out.extend(a ^ b for a, b in zip(blk, ks))
        ctr = (ctr + 1) & ((1 << 128) - 1)
    return bytes(out)


def aes_eax_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    n_mac = _omac_t(key, 0, nonce)
    h_mac = _omac_t(key, 1, aad)
    ct = _aes_ctr(key, n_mac, plaintext)
    c_mac = _omac_t(key, 2, ct)
    tag = bytes(a ^ b ^ c for a, b, c in zip(n_mac, h_mac, c_mac))
    return ct, tag


def aes_eax_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    n_mac = _omac_t(key, 0, nonce)
    h_mac = _omac_t(key, 1, aad)
    c_mac = _omac_t(key, 2, ciphertext)
    expected = bytes(a ^ b ^ c for a, b, c in zip(n_mac, h_mac, c_mac))
    if expected != tag:
        raise ValueError("AES-EAX authentication tag mismatch")
    return _aes_ctr(key, n_mac, ciphertext)


class AesEaxCipher:
    """SymAgent AEAD adapter for AES-EAX (deterministic 16-byte nonce = 0..15 for KAT harness)."""

    name = "AES-EAX"

    def __init__(self, key: bytes, *, variant: str = "AES-128-EAX", nonce: bytes | None = None, aad: bytes = b""):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES-EAX requires 128/192/256-bit AES key")
        self.key = bytes(key)
        self.variant = variant
        self.nonce = bytes(nonce) if nonce is not None else bytes(range(16))
        self.aad = bytes(aad)

    def encrypt_block(self, plaintext: bytes) -> bytes:
        ct, tag = aes_eax_encrypt(self.key, self.nonce, plaintext, self.aad)
        return ct + tag

    def decrypt_block(self, ciphertext_and_tag: bytes) -> bytes:
        if len(ciphertext_and_tag) < 16:
            raise ValueError("ciphertext+tag must be at least 16 bytes")
        ct, tag = ciphertext_and_tag[:-16], ciphertext_and_tag[-16:]
        return aes_eax_decrypt(self.key, self.nonce, ct, tag, self.aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_block(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_block(bytes.fromhex(ct_hex)).hex()
