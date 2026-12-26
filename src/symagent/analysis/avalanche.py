"""CLAASP-inspired statistical Avalanche, Diffusion & Strict Avalanche Criterion (SAC) evaluator.

Measures empirical bit diffusion and avalanche quality on any implemented block
cipher (full or reduced rounds when supported by the cipher class):
- **Avalanche mean**: average fraction of output bits flipped by a 1-bit input/key flip (ideal 0.5).
- **SAC max deviation**: ``max_{i, j} |P(out_j flips | in_i flips) - 0.5|`` (ideal 0.0).
- **Diffusion completeness**: fraction of ``(in_bit, out_bit)`` pairs showing nonzero dependence.
"""

from __future__ import annotations

import inspect
import random
import time
from typing import Any, Dict, Optional

from ..ciphers import IMPLEMENTATIONS


def _instantiate(cipher_slug: str, key: bytes, rounds: Optional[int] = None):
    cls = IMPLEMENTATIONS.get(cipher_slug.lower())
    if cls is None:
        raise ValueError(
            f"avalanche evaluator supports block ciphers {sorted(IMPLEMENTATIONS)}, not {cipher_slug!r}"
        )
    if rounds is not None:
        sig = inspect.signature(cls.__init__)
        if "rounds" in sig.parameters:
            return cls(key, rounds=int(rounds))
    return cls(key)


def _infer_sizes(cipher_slug: str) -> tuple[int, int]:
    """Return (block_bytes, key_bytes) for a registered block cipher."""
    cls = IMPLEMENTATIONS.get(cipher_slug.lower())
    if cls is None:
        raise ValueError(
            f"avalanche evaluator supports block ciphers {sorted(IMPLEMENTATIONS)}, not {cipher_slug!r}"
        )
    block_bytes = int(getattr(cls, "block_bytes", 8) or 8)
    key_bytes = int(getattr(cls, "key_bytes", 16) or 16)
    return block_bytes, key_bytes


def evaluate_avalanche(
    cipher_slug: str,
    *,
    rounds: Optional[int] = None,
    mode: str = "plaintext",
    trials: int = 64,
    max_input_bits: Optional[int] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """Compute empirical avalanche, SAC max deviation, and diffusion completeness."""
    t0 = time.time()
    mode = str(mode or "plaintext").strip().lower()
    if mode not in ("plaintext", "key"):
        raise ValueError("mode must be 'plaintext' or 'key'")
    block_bytes, key_bytes = _infer_sizes(cipher_slug)
    in_total_bits = (block_bytes if mode == "plaintext" else key_bytes) * 8
    out_bits = block_bytes * 8
    tested_in_bits = min(in_total_bits, int(max_input_bits)) if max_input_bits else in_total_bits
    trials = max(4, int(trials))

    rng = random.Random(seed)
    counts = [[0] * out_bits for _ in range(tested_in_bits)]

    for _ in range(trials):
        key = bytes(rng.getrandbits(8) for _ in range(key_bytes))
        pt = bytes(rng.getrandbits(8) for _ in range(block_bytes))
        base_cipher = _instantiate(cipher_slug, key, rounds=rounds)
        base_ct = int.from_bytes(base_cipher.encrypt_block(pt), "big")
        pt_int = int.from_bytes(pt, "big")
        key_int = int.from_bytes(key, "big")

        for i in range(tested_in_bits):
            if mode == "plaintext":
                flipped_pt = (pt_int ^ (1 << i)).to_bytes(block_bytes, "big")
                ct2 = int.from_bytes(base_cipher.encrypt_block(flipped_pt), "big")
            else:
                flipped_key = (key_int ^ (1 << i)).to_bytes(key_bytes, "big")
                c2 = _instantiate(cipher_slug, flipped_key, rounds=rounds)
                ct2 = int.from_bytes(c2.encrypt_block(pt), "big")
            diff = base_ct ^ ct2
            row = counts[i]
            while diff:
                lsb = diff & -diff
                j = lsb.bit_length() - 1
                row[j] += 1
                diff ^= lsb

    total_flips = 0
    nonzero_pairs = 0
    worst_dev = -1.0
    worst_pair = (0, 0, 0.0)
    for i in range(tested_in_bits):
        for j in range(out_bits):
            c = counts[i][j]
            total_flips += c
            if c > 0:
                nonzero_pairs += 1
            rate = c / float(trials)
            dev = abs(rate - 0.5)
            if dev > worst_dev:
                worst_dev = dev
                worst_pair = (i, j, round(rate, 4))

    total_pairs = tested_in_bits * out_bits
    avalanche_mean = total_flips / float(total_pairs * trials)
    completeness = nonzero_pairs / float(total_pairs)
    return {
        "cipher": cipher_slug.lower(),
        "method": "avalanche-sac",
        "mode": mode,
        "rounds": rounds,
        "trials": trials,
        "tested_input_bits": tested_in_bits,
        "output_bits": out_bits,
        "avalanche_mean": round(avalanche_mean, 5),
        "sac_max_deviation": round(worst_dev, 5),
        "diffusion_completeness": round(completeness, 5),
        "worst_pair": {
            "input_bit": worst_pair[0],
            "output_bit": worst_pair[1],
            "flip_rate": worst_pair[2],
        },
        "elapsed_seconds": round(time.time() - t0, 4),
        "verified": True,
    }
