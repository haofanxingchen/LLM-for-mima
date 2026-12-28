"""AES-CBC-MAC & Encrypted CBC-MAC / ECBC-MAC (ISO/IEC 9797-1 Algorithms 1 & 2).

Implements both:
  - Raw CBC-MAC (ISO 9797-1 Alg. 1): secure ONLY for fixed-length messages
    (exhibits classic 2-query variable-length forgery T(M1 || (M2 ^ T(M1))) = T(M2)!);
  - Encrypted CBC-MAC / ECBC-MAC (ISO 9797-1 Alg. 2 / Bellare-Kilian-Rogaway):
    dual-key (K1 || K2) final encryption E_{K2}(CBC_{K1}(pad(M))), provably secure
    on arbitrary-length messages up to the 2^64 birthday bound.
"""

from __future__ import annotations

from .aes import AesCipher


def _pad_iso9797_m2(msg: bytes) -> bytes:
    """ISO/IEC 9797-1 Padding Method 2 (mandatory 0x80 followed by zero bytes)."""
    out = bytearray(msg)
    out.append(0x80)
    while len(out) % 16 != 0:
        out.append(0x00)
    return bytes(out)


def aes_cbc_mac_raw(key16: bytes, msg: bytes) -> bytes:
    """Raw single-key AES-CBC-MAC on block-aligned message (ISO 9797-1 Alg. 1)."""
    if len(msg) == 0 or len(msg) % 16 != 0:
        raise ValueError("raw CBC-MAC requires non-empty 16-byte-aligned message")
    aes = AesCipher(key16)
    x = bytes(16)
    for off in range(0, len(msg), 16):
        blk = msg[off : off + 16]
        x = aes.encrypt_block(bytes(a ^ b for a, b in zip(x, blk)))
    return x


def aes_ecbc_mac(key32: bytes, msg: bytes) -> bytes:
    """Dual-key Encrypted CBC-MAC (ISO 9797-1 Alg. 2 / EMAC) with 10* padding."""
    if len(key32) != 32:
        raise ValueError("ECBC-MAC requires 32-byte dual key (K1 || K2)")
    c1 = AesCipher(key32[:16])
    c2 = AesCipher(key32[16:])
    padded = _pad_iso9797_m2(msg)
    x = bytes(16)
    for off in range(0, len(padded), 16):
        blk = padded[off : off + 16]
        x = c1.encrypt_block(bytes(a ^ b for a, b in zip(x, blk)))
    return c2.encrypt_block(x)


class AesCbcMacCipher:
    name = "AES-CBC-MAC"

    def __init__(self, key: bytes, *, variant: str = "AES-128-ECBC-MAC"):
        self.key = bytes(key)
        self.variant = variant
        self.is_raw = "raw" in variant.lower() or len(key) == 16

    def digest(self, data: bytes) -> bytes:
        if self.is_raw and len(self.key) == 16:
            blk = data if (len(data) > 0 and len(data) % 16 == 0) else _pad_iso9797_m2(data)
            return aes_cbc_mac_raw(self.key, blk)
        return aes_ecbc_mac(self.key, data)

    def digest_hex(self, msg_hex: str) -> str:
        return self.digest(bytes.fromhex(msg_hex)).hex()

    def encrypt_hex(self, msg_hex: str) -> str:
        return self.digest_hex(msg_hex)
