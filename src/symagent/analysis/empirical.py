"""Generic reference-implementation differential sampler.

This is the last-resort analysis tier for algorithms that do not yet have a
DDT/linear/CP-SAT model.  It samples ``f(x) xor f(x^delta)`` through the
reference implementation and reports the empirical output-difference
distribution.  It is explicitly empirical: it is not a characteristic search
and makes no probability claim beyond the sampled data.
"""

from __future__ import annotations

import random
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..ciphers import create_cipher


def _make(slug: str, variant: Optional[str]):
    """Try key/nonce sizes until the reference adapter constructs successfully."""
    for key_len in (32, 24, 16, 10, 8, 4, 0):
        for nonce_len in (16, 12, 10, 8, 0):
            try:
                key = bytes(key_len)
                nonce = bytes(nonce_len)
                obj = create_cipher(
                    slug, key.hex(), variant=variant,
                    nonce_hex=nonce.hex() if nonce_len else None,
                )
                return obj, key_len, nonce_len
            except Exception:
                continue
    raise ValueError(f"could not construct reference adapter for {slug}/{variant}")


def _sample_once(obj: Any, data: bytes) -> bytes:
    if hasattr(obj, "encrypt_block"):
        size = int(getattr(obj, "block_bytes", len(data)) or len(data))
        return obj.encrypt_block(data[:size])
    if hasattr(obj, "encrypt_bytes"):
        return obj.encrypt_bytes(data)
    if hasattr(obj, "digest_hex"):
        return bytes.fromhex(obj.digest_hex(data.hex()))
    if hasattr(obj, "digest"):
        return obj.digest(data)
    raise TypeError(f"no encryption/digest method on {type(obj).__name__}")


@dataclass
class EmpiricalResult:
    cipher: str
    variant: Optional[str]
    samples: int
    input_diff: str
    target_diff: Optional[str]
    target_hits: Optional[int]
    probability: Optional[float]
    top_differences: List[Dict[str, Any]]
    output_bits: int
    seconds: float
    status: str = "empirical"
    message: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "cipher": self.cipher,
            "variant": self.variant,
            "method": "sample",
            "kind": "monte-carlo",
            "status": self.status,
            "samples": self.samples,
            "input_diff": self.input_diff,
            "target_diff": self.target_diff,
            "target_hits": self.target_hits,
            "probability": self.probability,
            "top_differences": self.top_differences,
            "output_bits": self.output_bits,
            "seconds": self.seconds,
            "solve_seconds": self.seconds,
            "message": self.message,
            "evidence": self.evidence,
            "verified": False,
            "empirical": True,
        }


def sample(cipher: str, variant: Optional[str] = None, input_diff: int = 1,
           samples: int = 200, target: Optional[bytes] = None,
           seed: int = 0, length: int = 16) -> EmpiricalResult:
    slug = cipher.lower()
    t0 = time.time()
    obj, key_len, nonce_len = _make(slug, variant)
    is_stream = hasattr(obj, "encrypt_bytes") and nonce_len > 0
    rng = random.Random(seed)
    counts: Counter = Counter()
    hits = 0
    if is_stream:
        # Stream/AEAD: compare keystreams with a nonce difference.
        data_len = int(getattr(obj, "block_bytes", length) or length)
        diff = int(input_diff).to_bytes(nonce_len, "big", signed=False)
        key = bytes(key_len)
        for _ in range(max(1, int(samples))):
            base_nonce = bytes(rng.randrange(256) for _ in range(nonce_len))
            other_nonce = bytes(a ^ b for a, b in zip(base_nonce, diff))
            left_obj = create_cipher(slug, key.hex(), variant=variant, nonce_hex=base_nonce.hex())
            right_obj = create_cipher(slug, key.hex(), variant=variant, nonce_hex=other_nonce.hex())
            left = _sample_once(left_obj, bytes(data_len))
            right = _sample_once(right_obj, bytes(data_len))
            out = bytes(a ^ b for a, b in zip(left, right))
            counts[out] += 1
            if target is not None and out == target:
                hits += 1
        mode = "nonce-keystream"
        message = "stream/AEAD keystream sampling with nonce differences; not a characteristic search"
    else:
        size = int(getattr(obj, "block_bytes", length) or length)
        data_len = max(size, 1)
        diff = int(input_diff).to_bytes(data_len, "big", signed=False)
        for _ in range(max(1, int(samples))):
            base = bytes(rng.randrange(256) for _ in range(data_len))
            other = bytes(a ^ b for a, b in zip(base, diff))
            left = _sample_once(obj, base)
            right = _sample_once(obj, other)
            out = bytes(a ^ b for a, b in zip(left, right))
            counts[out] += 1
            if target is not None and out == target:
                hits += 1
        mode = "plaintext"
        message = "reference-implementation plaintext differential sampling; not a characteristic search"
    top = counts.most_common(8)
    probability = (hits / samples) if target is not None else None
    return EmpiricalResult(
        cipher=slug,
        variant=variant,
        samples=samples,
        input_diff=diff.hex(),
        target_diff=target.hex() if target is not None else None,
        target_hits=hits if target is not None else None,
        probability=probability,
        top_differences=[{"diff": d.hex(), "count": c} for d, c in top],
        output_bits=len(left) * 8,
        seconds=round(time.time() - t0, 3),
        status="empirical",
        message=message,
        evidence={"mode": mode},
    )
