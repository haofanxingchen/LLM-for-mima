"""CT-RSA 2024 Ascon-Prf Arbitrary-Output Keyed Sponge PRF (Dobraunig, Eichlseder, Mendel, Schlaffer).

Uses 128-bit key, 256-bit absorption rate, 128-bit squeeze rate, Ascon-p[12], and distinct
PRF IV 0x80808C0000000000 (domain-separated from Ascon-Mac IV 0x80808C0000000080).
"""
from __future__ import annotations

from typing import Optional

from .ascon_mac import ascon_mac


def ascon_prf(key: bytes, message: bytes, *, out_len: int = 32) -> bytes:
    return ascon_mac(key, message, tag_len=out_len, prf_mode=True)


class AsconPrfCipher:
    def __init__(self, key: bytes, nonce: bytes = b"", variant: Optional[str] = None, counter: int = 0) -> None:
        self._key = key
        self._out_len = int(counter) if counter > 0 else 32
        self._variant = variant or "Ascon-Prf"

    def digest(self, data: bytes) -> bytes:
        return ascon_prf(self._key, data, out_len=self._out_len)

    def digest_hex(self, data_hex: str) -> str:
        return self.digest(bytes.fromhex(data_hex)).hex()

    def encrypt_hex(self, plaintext_hex: str) -> str:
        return self.digest_hex(plaintext_hex)
