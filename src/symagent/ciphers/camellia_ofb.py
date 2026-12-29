"""ISO/IEC 10116 / NTT Camellia-128-OFB (128-bit Output Feedback Mode)."""
from __future__ import annotations

from typing import Optional

from .camellia import CamelliaCipher


def camellia_ofb_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("Camellia-OFB requires a 16-byte IV")
    cam = CamelliaCipher(key)
    state = iv
    out = bytearray()
    for i in range(0, len(data), 16):
        state = cam.encrypt_block(state)
        chunk = data[i : i + 16]
        out.extend(bytes(a ^ b for a, b in zip(chunk, state)))
    return bytes(out)


class CamelliaOfbCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._iv = nonce if len(nonce) == 16 else bytes(16)
        self._variant = variant or "Camellia-128-OFB"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return camellia_ofb_crypt(self._key, self._iv, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return camellia_ofb_crypt(self._key, self._iv, data)

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(plaintext_hex)).hex()

    def decrypt_hex(self, ciphertext_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ciphertext_hex)).hex()
