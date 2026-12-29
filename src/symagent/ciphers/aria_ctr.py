"""ARIA-CTR Parallel Counter Mode (IETF RFC 5794 / KS X 1213).

Parallelizable stream mode over Korean national involutive SPN block cipher ARIA.
"""

from __future__ import annotations

from typing import Optional

from .aria import AriaCipher


def aria_ctr_crypt(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    if len(initial_counter) != 16:
        raise ValueError("ARIA-CTR requires a 16-byte initial counter block")
    c = AriaCipher(key)
    ctr = int.from_bytes(initial_counter, "big")
    mask128 = (1 << 128) - 1
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = c.encrypt_block(ctr.to_bytes(16, "big"))
        out.extend(a ^ b for a, b in zip(data[off : off + 16], ks))
        ctr = (ctr + 1) & mask128
    return bytes(out)


class AriaCtrCipher:
    name = "ARIA-CTR"
    block_bytes = 16

    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, *, counter: int = 0):
        self.key = bytes(key)
        self.icb = bytes(nonce) if nonce else counter.to_bytes(16, "big")
        self.variant = variant or f"ARIA-{len(key) * 8}-CTR"

    def encrypt_bytes(self, data: bytes) -> bytes:
        return aria_ctr_crypt(self.key, self.icb, data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return aria_ctr_crypt(self.key, self.icb, data)

    def encrypt_hex(self, pt_hex: str) -> str:
        return self.encrypt_bytes(bytes.fromhex(pt_hex)).hex()

    def decrypt_hex(self, ct_hex: str) -> str:
        return self.decrypt_bytes(bytes.fromhex(ct_hex)).hex()
