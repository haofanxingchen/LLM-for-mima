"""Empirical integral-distinguisher evaluation.

This is intentionally narrower than a division-property search: the caller
chooses a set of active input bits, the module enumerates all 2^k values for
several random keys/bases, and reports output bits whose XOR sum is zero in
every trial.  It validates known integral distinguishers (e.g. PRESENT's
7-round 16th-order property) and provides a reproducible baseline for future
bit-based division-property search.

It is *empirical*: ``status=empirical`` is not a proof of an integral property.
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..ciphers.gift import GiftCipher
from ..ciphers.present import PresentCipher


@dataclass
class IntegralResult:
    cipher: str
    rounds: int
    active_bits: List[int]
    data_log2: int
    trials: int
    balanced_bits: List[int]
    balanced_mask: str
    status: str
    solve_seconds: float
    message: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "method": "integral",
            "kind": "integral-empirical",
            "rounds": self.rounds,
            "active_bits": self.active_bits,
            "data_log2": self.data_log2,
            "trials": self.trials,
            "balanced_bits": self.balanced_bits,
            "balanced_bits_count": len(self.balanced_bits),
            "balanced_mask": self.balanced_mask,
            "status": self.status,
            "solve_seconds": self.solve_seconds,
            "message": self.message,
            "evidence": self.evidence,
            "empirical": self.status == "empirical",
            "verified": False,
        }


def _cipher(slug: str, key: bytes, rounds: int):
    slug = slug.lower()
    if slug == "present":
        return PresentCipher(key, rounds=rounds)
    if slug == "gift":
        return GiftCipher(key, rounds=rounds)
    raise ValueError(f"integral-eval currently supports present/gift, not {slug!r}")


def _key_size(slug: str) -> int:
    return 10 if slug.lower() == "present" else 16


def evaluate(cipher: str, rounds: int, active_bits: List[int],
             keys: int = 2, bases: int = 2, seed: int = 0,
             max_active_bits: int = 16, timeout: float = 120.0) -> IntegralResult:
    slug = cipher.lower()
    active_bits = sorted({int(bit) for bit in active_bits})
    if not active_bits:
        raise ValueError("active_bits must not be empty")
    if len(active_bits) > max_active_bits:
        raise ValueError(f"active_bits={len(active_bits)} exceeds max_active_bits={max_active_bits}")
    if any(bit < 0 or bit >= 64 for bit in active_bits):
        raise ValueError("active bit indices must be in 0..63")
    if rounds < 1:
        raise ValueError("rounds must be >= 1")
    keys = max(1, int(keys))
    bases = max(1, int(bases))
    rng = random.Random(seed)
    active_mask = sum(1 << bit for bit in active_bits)
    block_bits = 64
    data_log2 = len(active_bits)
    start = time.time()
    common_balanced: Optional[set] = None
    evidence: List[Dict[str, Any]] = []
    for trial in range(keys * bases):
        key = bytes(rng.randrange(256) for _ in range(_key_size(slug)))
        base = rng.getrandbits(block_bits) & ~active_mask
        algo = _cipher(slug, key, rounds)
        acc = 0
        for value in range(1 << len(active_bits)):
            plaintext = base
            for i, bit in enumerate(active_bits):
                if (value >> i) & 1:
                    plaintext |= 1 << bit
            acc ^= int.from_bytes(algo.encrypt_block(plaintext.to_bytes(8, "big")), "big")
        balanced = {bit for bit in range(block_bits) if ((acc >> bit) & 1) == 0}
        common_balanced = balanced if common_balanced is None else (common_balanced & balanced)
        evidence.append({
            "trial": trial,
            "key_hex": key.hex(),
            "base_hex": f"{base:016x}",
            "balanced_count": len(balanced),
        })
        if time.time() - start > timeout:
            return IntegralResult(
                cipher=slug, rounds=rounds, active_bits=active_bits, data_log2=data_log2,
                trials=trial + 1, balanced_bits=[], balanced_mask="0" * 16,
                status="timeout", solve_seconds=round(time.time() - start, 3),
                message="time budget reached",
                evidence={"trials": evidence, "balanced_intersection": 0},
            )
    balanced_bits = sorted(common_balanced or set())
    mask = sum(1 << bit for bit in balanced_bits)
    return IntegralResult(
        cipher=slug,
        rounds=rounds,
        active_bits=active_bits,
        data_log2=data_log2,
        trials=keys * bases,
        balanced_bits=balanced_bits,
        balanced_mask=f"{mask:016x}",
        status="empirical",
        solve_seconds=round(time.time() - start, 3),
        message="balanced bits are the intersection over all trials; empirical, not a proof",
        evidence={"trials": evidence, "balanced_intersection": len(balanced_bits)},
    )


def parse_bits(text: str) -> List[int]:
    """Parse ``0-15`` or ``0,1,2,3`` into a sorted bit list."""
    bits: List[int] = []
    for part in str(text).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            bits.extend(range(int(lo), int(hi) + 1))
        else:
            bits.append(int(part))
    return sorted(set(bits))
