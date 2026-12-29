"""KS X 1213 / IETF RFC 4269 SEED-128-CTR (128-bit Counter Mode)."""
from __future__ import annotations

from typing import Optional

from .seed import SeedCipher


def seed_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("SEED-CTR requires a 16-byte initial counter block")
    seed = SeedCipher(key)
    ctr = int.from_bytes(iv, "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = seed.encrypt_block((ctr & ((1 << 128) - 1)).to_bytes(16, "big"))
        ctr += 1
        chunk = data[i : i + 16]
        out.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
    return bytes(out)


class SeedCtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 16 else bytes(16)
        self._variant = variant or "SEED-128-CTR"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return seed_ctr_crypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return seed_ctr_crypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
