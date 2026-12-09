from __future__ import annotations

from typing import Optional

from .aes import AesCipher
from .base import BlockCipher
from .des import DesCipher
from .gift import GiftCipher
from .hash import HashFunction
from .present import PresentCipher
from .simon import SimonCipher, simon_from_variant
from .sm4 import Sm4Cipher
from .speck import SpeckCipher, speck_from_variant
from .tea import TeaCipher
from .xtea import XteaCipher

IMPLEMENTATIONS = {
    "present": PresentCipher,
    "speck": SpeckCipher,
    "simon": SimonCipher,
    "sm4": Sm4Cipher,
    "aes": AesCipher,
    "des": DesCipher,
    "gift": GiftCipher,
    "tea": TeaCipher,
    "xtea": XteaCipher,
}

HASH_SLUGS = {"md5", "sha1", "sha256", "sha512", "sm3", "sha3"}


def create_cipher(slug: str, key_hex: str, variant: Optional[str] = None):
    slug = slug.lower()
    if slug in HASH_SLUGS:
        return HashFunction(slug, variant)
    key = bytes.fromhex(key_hex)
    if slug == "speck":
        if not variant:
            raise ValueError("SPECK requires a variant such as SPECK64/128")
        return speck_from_variant(variant, key)
    if slug == "simon":
        if not variant:
            raise ValueError("SIMON requires a variant such as SIMON64/128")
        return simon_from_variant(variant, key)
    if slug not in IMPLEMENTATIONS:
        raise KeyError(f"no reference implementation for cipher '{slug}'")
    return IMPLEMENTATIONS[slug](key)  # type: ignore[call-arg]


def supported() -> list[str]:
    return sorted(set(IMPLEMENTATIONS) | HASH_SLUGS)
