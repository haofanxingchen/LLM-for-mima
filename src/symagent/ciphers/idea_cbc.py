"""ISO/IEC 18033-3 / OpenPGP IDEA-128-CBC (64-Bit Block Cipher Chaining Mode)."""
from __future__ import annotations

from typing import Optional

from .idea import IdeaCipher


def idea_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 8 or len(data) % 8 != 0:
        raise ValueError("IDEA-CBC requires 8-byte IV and 8-byte aligned data")
    ic = IdeaCipher(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(data), 8):
        x = bytes(a ^ b for a, b in zip(data[off : off + 8], prev))
        prev = ic.encrypt_block(x)
        out.extend(prev)
    return bytes(out)


def idea_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 8 or len(data) % 8 != 0:
        raise ValueError("IDEA-CBC requires 8-byte IV and 8-byte aligned data")
    ic = IdeaCipher(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(data), 8):
        blk = data[off : off + 8]
        dec = ic.decrypt_block(blk)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return bytes(out)


class IdeaCbcCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self.key = bytes(key)
        self.iv = nonce if len(nonce) == 8 else bytes(8)
        self.variant = variant or "IDEA-128-CBC"

    def encrypt_hex(self, pt_hex: str) -> str:
        return idea_cbc_encrypt(self.key, self.iv, bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return idea_cbc_decrypt(self.key, self.iv, bytes.fromhex(ct_hex)).hex()
