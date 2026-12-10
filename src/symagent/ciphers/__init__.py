from __future__ import annotations

from typing import Optional

from .aes import AesCipher
from .base import BlockCipher
from .camellia import CamelliaCipher
from .cham import ChamCipher
from .des import DesCipher
from .gift import GiftCipher
from .hash import HashFunction
from .hight import HightCipher
from .lea import LeaCipher
from .led import LedCipher
from .piccolo import PiccoloCipher
from .present import PresentCipher
from .prince import PrinceCipher
from .rectangle import RectangleCipher
from .simon import SimonCipher, simon_from_variant
from .sm4 import Sm4Cipher
from .speck import SpeckCipher, speck_from_variant
from .stream import ChaCha20Cipher, Salsa20Cipher
from .tea import TeaCipher
from .twine import TwineCipher
from .xtea import XteaCipher

IMPLEMENTATIONS = {
    "piccolo": PiccoloCipher,
    "present": PresentCipher,
    "prince": PrinceCipher,
    "rectangle": RectangleCipher,
    "speck": SpeckCipher,
    "simon": SimonCipher,
    "sm4": Sm4Cipher,
    "aes": AesCipher,
    "camellia": CamelliaCipher,
    "cham": ChamCipher,
    "des": DesCipher,
    "gift": GiftCipher,
    "hight": HightCipher,
    "lea": LeaCipher,
    "led": LedCipher,
    "tea": TeaCipher,
    "twine": TwineCipher,
    "xtea": XteaCipher,
}

HASH_SLUGS = {"md5", "sha1", "sha256", "sha512", "sm3", "sha3"}
STREAM_IMPLEMENTATIONS = {
    "chacha20": ChaCha20Cipher,
    "salsa20": Salsa20Cipher,
}


def create_cipher(slug: str, key_hex: str, variant: Optional[str] = None,
                  nonce_hex: Optional[str] = None, counter: int = 0):
    slug = slug.lower()
    if slug in HASH_SLUGS:
        return HashFunction(slug, variant)
    key = bytes.fromhex(key_hex)
    if slug in STREAM_IMPLEMENTATIONS:
        nonce = bytes.fromhex(nonce_hex or "")
        return STREAM_IMPLEMENTATIONS[slug](key, nonce, counter=counter)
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
    if slug == "cham":
        return IMPLEMENTATIONS[slug](key, variant)  # type: ignore[call-arg]
    return IMPLEMENTATIONS[slug](key)  # type: ignore[call-arg]


def supported() -> list[str]:
    return sorted(set(IMPLEMENTATIONS) | HASH_SLUGS | set(STREAM_IMPLEMENTATIONS))
