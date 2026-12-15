"""Family-aware analysis targets for platform coverage audits."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

TARGET_METHODS: Dict[str, Tuple[str, ...]] = {
    "differential": ("differential", "differential-hull", "sample"),
    "linear": ("linear", "linear-hull"),
    "integral": ("integral", "integral-division", "division-property"),
    "impossible-differential": ("impossible-differential",),
    "boomerang-rectangle": ("boomerang", "rectangle"),
    "differential-linear": ("differential-linear",),
    "key-recovery": ("key-recovery",),
}

HASH_TARGET_METHODS: Dict[str, Tuple[str, ...]] = {
    "hash-differential": ("hash-differential", "message-modification"),
}

MERKLE_DAMGARD = {"md5", "sha1", "sha256", "sha512", "sm3"}


def required_targets(
    slug: str,
    family: Optional[str] = None,
    structure: Optional[str] = None,
) -> Dict[str, Tuple[str, ...]]:
    """Return the method families that are meaningful for one cipher.

    Block ciphers and AEAD/stream constructions are checked against the full
    seven-family matrix.  Pure permutations and components have no key, so
    key-recovery is not required.  Merkle-Damgard hashes are checked against
    hash-differential/message-modification rather than block-cipher methods.
    """
    slug = str(slug or "").lower()
    family = str(family or "").lower()
    structure_l = str(structure or "").lower()
    if slug in MERKLE_DAMGARD or structure_l == "merkle-damgard":
        return dict(HASH_TARGET_METHODS)
    if family in ("permutation", "component") or "sponge" in structure_l:
        return {k: v for k, v in TARGET_METHODS.items() if k != "key-recovery"}
    return dict(TARGET_METHODS)
