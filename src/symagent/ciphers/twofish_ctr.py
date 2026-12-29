"""NIST SP 800-38A Counter Mode over AES Finalist Twofish-128."""
from __future__ import annotations

from typing import Optional

from .twofish import TwofishCipher


def twofish_ctr_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("Twofish-CTR requires a 16-byte initial counter block")
    tc = TwofishCipher(key)
    ctr = int.from_bytes(iv, "big")
    mask = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = tc.encrypt_block(ctr.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        ctr = (ctr + 1) & mask
    return bytes(out)


class TwofishCtrCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 16 else bytes(16)
        self.variant = variant or "Twofish-128-CTR"

    def encrypt_hex(self, pt_hex: str) -> str:
        return twofish_ctr_crypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return twofish_ctr_crypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
