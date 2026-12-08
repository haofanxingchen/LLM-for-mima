from __future__ import annotations

from typing import Optional

from .aes import AesCipher
from .base import BlockCipher
from .present import PresentCipher
from .sm4 import Sm4Cipher
from .speck import SpeckCipher, speck_from_variant

IMPLEMENTATIONS = {
    "present": PresentCipher,
    "speck": SpeckCipher,
    "sm4": Sm4Cipher,
    "aes": AesCipher,
}


def create_cipher(slug: str, key_hex: str, variant: Optional[str] = None) -> BlockCipher:
    slug = slug.lower()
    key = bytes.fromhex(key_hex)
    if slug == "speck":
        if not variant:
            raise ValueError("SPECK requires a variant such as SPECK64/128")
        return speck_from_variant(variant, key)
    if slug not in IMPLEMENTATIONS:
        raise KeyError(f"no reference implementation for cipher '{slug}'")
    return IMPLEMENTATIONS[slug](key)  # type: ignore[call-arg]


def supported() -> list[str]:
    return sorted(IMPLEMENTATIONS)
