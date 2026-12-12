from __future__ import annotations

from typing import Optional

from .aes import AesCipher
from .alzette import AlzetteCipher
from .ascon import AsconAeadCipher, AsconHash
from .base import BlockCipher
from .belt import BeltCipher
from .camellia import CamelliaCipher
from .cham import ChamCipher
from .clefia import ClefiaCipher
from .craft import CraftCipher
from .des import DesCipher
from .gift import GiftCipher
from .gimli import GimliHash, GimliPermutation
from .grain128 import Grain128Cipher
from .grain128aead import Grain128AeadCipher
from .hash import HashFunction
from .hight import HightCipher
from .lblock import LblockCipher
from .lea import LeaCipher
from .led import LedCipher
from .midori import Midori64Cipher
from .photon import PhotonCipher
from .piccolo import PiccoloCipher
from .present import PresentCipher
from .prince import PrinceCipher
from .rectangle import RectangleCipher
from .simon import SimonCipher, simon_from_variant
from .skinny import SkinnyCipher
from .sm4 import Sm4Cipher
from .sparx import SparxCipher
from .speck import SpeckCipher, speck_from_variant
from .stream import ChaCha20Cipher, Salsa20Cipher
from .tea import TeaCipher
from .trivium import TriviumCipher
from .twine import TwineCipher
from .warp import WarpCipher
from .xoodoo import XoodooPermutation
from .xtea import XteaCipher
from .zuc import ZucCipher

IMPLEMENTATIONS = {
    "piccolo": PiccoloCipher,
    "present": PresentCipher,
    "prince": PrinceCipher,
    "rectangle": RectangleCipher,
    "speck": SpeckCipher,
    "simon": SimonCipher,
    "sm4": Sm4Cipher,
    "aes": AesCipher,
    "alzette": AlzetteCipher,
    "belt": BeltCipher,
    "camellia": CamelliaCipher,
    "cham": ChamCipher,
    "clefia": ClefiaCipher,
    "craft": CraftCipher,
    "des": DesCipher,
    "gift": GiftCipher,
    "hight": HightCipher,
    "lblock": LblockCipher,
    "lea": LeaCipher,
    "led": LedCipher,
    "midori": Midori64Cipher,
    "skinny": SkinnyCipher,
    "sparx": SparxCipher,
    "tea": TeaCipher,
    "twine": TwineCipher,
    "warp": WarpCipher,
    "xtea": XteaCipher,
}

HASH_SLUGS = {"md5", "sha1", "sha256", "sha512", "sm3", "sha3", "gimli", "xoodoo", "photon"}
STREAM_IMPLEMENTATIONS = {
    "chacha20": ChaCha20Cipher,
    "salsa20": Salsa20Cipher,
    "trivium": TriviumCipher,
    "grain-128": Grain128Cipher,
    "zuc": ZucCipher,
}


def create_cipher(slug: str, key_hex: str, variant: Optional[str] = None,
                  nonce_hex: Optional[str] = None, counter: int = 0):
    slug = slug.lower()
    key = bytes.fromhex(key_hex)
    nonce = bytes.fromhex(nonce_hex or "")

    if slug == "ascon":
        if variant and "HASH" in variant.upper():
            return AsconHash(key, nonce, variant, counter=counter)
        return AsconAeadCipher(key, nonce, variant or "Ascon-128", counter=counter)
    if slug == "grain-128aead":
        return Grain128AeadCipher(key, nonce, counter=counter)
    if slug == "photon":
        return PhotonCipher(key, nonce, variant or "PHOTON-128/16/16", counter=counter)
    if slug == "xoodoo":
        return XoodooPermutation(key, nonce, variant or "Xoodoo[12]", counter=counter)
    if slug == "gimli":
        if variant and "HASH" in variant.upper():
            return GimliHash(key, nonce, variant, counter=counter)
        return GimliPermutation(key, nonce, variant or "Gimli", counter=counter)
    if slug in HASH_SLUGS:
        return HashFunction(slug, variant)
    if slug in STREAM_IMPLEMENTATIONS:
        return STREAM_IMPLEMENTATIONS[slug](key, nonce, counter=counter)
    if slug == "speck":
        if not variant:
            raise ValueError("SPECK requires a variant such as SPECK64/128")
        return speck_from_variant(variant, key)
    if slug == "simon":
        if not variant:
            raise ValueError("SIMON requires a variant such as SIMON64/128")
        return simon_from_variant(variant, key)
    if slug == "craft":
        return CraftCipher(key, nonce or bytes(8))
    if slug in ("skinny", "sparx"):
        if not variant:
            raise ValueError(f"{slug.upper()} requires a variant")
        return IMPLEMENTATIONS[slug](key, variant)  # type: ignore[call-arg]
    if slug not in IMPLEMENTATIONS:
        raise KeyError(f"no reference implementation for cipher '{slug}'")
    if slug == "cham":
        return IMPLEMENTATIONS[slug](key, variant)  # type: ignore[call-arg]
    return IMPLEMENTATIONS[slug](key)  # type: ignore[call-arg]


def supported() -> list[str]:
    return sorted(set(IMPLEMENTATIONS) | HASH_SLUGS | set(STREAM_IMPLEMENTATIONS)
                  | {"ascon", "grain-128aead"})
