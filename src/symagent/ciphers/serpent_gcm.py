"""AES Finalist Serpent-128 + NIST SP 800-38D GHASH Authenticated Encryption."""
from __future__ import annotations

from typing import Optional, Tuple
from .aes_gcm import ghash as _ghash
from .serpent import SerpentCipher


def _inc32(cb: bytes) -> bytes:
    return cb[:12] + (((int.from_bytes(cb[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big"))


def _gctr(cipher: SerpentCipher, icb: bytes, data: bytes) -> bytes:
    out = bytearray()
    cb = icb
    for off in range(0, len(data), 16):
        ks = cipher.encrypt_block(cb)
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        cb = _inc32(cb)
    return bytes(out)


def serpent_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
    sc = SerpentCipher(key)
    h_int = int.from_bytes(sc.encrypt_block(bytes(16)), "big")
    j0 = nonce + bytes([0, 0, 0, 1]) if len(nonce) == 12 else bytes(16)
    ct = _gctr(sc, _inc32(j0), plaintext)
    s_int = _ghash(h_int, aad, ct)
    t_mask = int.from_bytes(sc.encrypt_block(j0), "big")
    return ct, (s_int ^ t_mask).to_bytes(16, "big")


def serpent_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    sc = SerpentCipher(key)
    h_int = int.from_bytes(sc.encrypt_block(bytes(16)), "big")
    j0 = nonce + bytes([0, 0, 0, 1]) if len(nonce) == 12 else bytes(16)
    s_int = _ghash(h_int, aad, ciphertext)
    t_mask = int.from_bytes(sc.encrypt_block(j0), "big")
    if (s_int ^ t_mask).to_bytes(16, "big") != tag:
        raise ValueError("Serpent-GCM authentication failed")
    return _gctr(sc, _inc32(j0), ciphertext)


class SerpentGcmCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.nonce = nonce if len(nonce) == 12 else bytes(12)
        self.variant = variant or "Serpent-128-GCM"

    def seal(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        return serpent_gcm_encrypt(self.key, self.nonce, plaintext, aad)

    def open(self, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
        return serpent_gcm_decrypt(self.key, self.nonce, ciphertext, tag, aad)

    def encrypt_hex(self, pt_hex: str) -> str:
        ct, tag = self.seal(bytes.fromhex(pt_hex))
        return (ct + tag).hex()

    def decrypt_hex(self, ct_tag_hex: str) -> str:
        raw = bytes.fromhex(ct_tag_hex)
        return self.open(raw[:-16], raw[-16:]).hex()
