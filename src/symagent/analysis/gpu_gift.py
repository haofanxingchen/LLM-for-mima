"""GPU/CPU differential sampler for reduced-round GIFT-64.

The sampler estimates the probability of a fixed input/output difference by
encrypting many random pairs.  Round keys and constants cancel in differences,
so the sampler can skip them.  It is a complement to CP-SAT trail search:
CP-SAT gives a single trail/weight, while sampling estimates the full
fixed-difference probability, including clustering.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import torch

from ..ciphers.gift import P_TABLE, SBOX


def _device(name: str = "auto") -> torch.device:
    if name == "cpu":
        return torch.device("cpu")
    if name == "cuda" and torch.cuda.is_available():
        return torch.device("cuda")
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


def _bits_from_int(x: torch.Tensor, n: int = 64) -> list[torch.Tensor]:
    return [((x >> (n - 1 - i)) & 1).to(torch.int8) for i in range(n)]


def _sbox_layer(bits: list[torch.Tensor]) -> list[torch.Tensor]:
    out = [None] * 64
    table = torch.tensor(SBOX, dtype=torch.int8, device=bits[0].device)
    for j in range(16):
        b = bits[4 * j:4 * j + 4]
        val = (b[0] << 3) | (b[1] << 2) | (b[2] << 1) | b[3]
        s = table[val.long()]
        out[4 * j] = (s >> 3) & 1
        out[4 * j + 1] = (s >> 2) & 1
        out[4 * j + 2] = (s >> 1) & 1
        out[4 * j + 3] = s & 1
    return out


def _perm_layer(bits: list[torch.Tensor]) -> list[torch.Tensor]:
    out = [None] * 64
    for i, p in enumerate(P_TABLE):
        out[p] = bits[i]
    return out


def _encrypt_bits(bits: list[torch.Tensor], rounds: int) -> list[torch.Tensor]:
    for _ in range(rounds):
        bits = _sbox_layer(bits)
        bits = _perm_layer(bits)
    return bits


def _target_bits(value: int) -> list[int]:
    return [(value >> (63 - i)) & 1 for i in range(64)]


def estimate(
    rounds: int,
    input_diff: int,
    output_diff: int,
    samples: int = 1_000_000,
    batch_size: int = 262_144,
    device: str = "auto",
    seed: int = 0,
) -> Dict[str, Any]:
    dev = _device(device)
    gen = torch.Generator(device=dev)
    gen.manual_seed(seed)
    target = _target_bits(output_diff)
    matches = 0
    total = 0
    in_bits = _target_bits(input_diff)
    while total < samples:
        n = min(batch_size, samples - total)
        x = torch.randint(0, 2**63 - 1, (n,), dtype=torch.int64, device=dev, generator=gen)
        # add the top bit so the full 64-bit space is covered
        high = torch.randint(0, 2, (n,), dtype=torch.int64, device=dev, generator=gen)
        x = x | (high << 63)
        x2 = x
        for i, b in enumerate(in_bits):
            if b:
                x2 = x2 ^ (1 << (63 - i))
        b1 = _encrypt_bits(_bits_from_int(x), rounds)
        b2 = _encrypt_bits(_bits_from_int(x2), rounds)
        match = torch.ones(n, dtype=torch.bool, device=dev)
        for i, t in enumerate(target):
            match &= ((b1[i] ^ b2[i]) == t)
        matches += int(match.sum().item())
        total += n
    p = matches / total if total else 0.0
    import math

    return {
        "cipher": "gift",
        "rounds": rounds,
        "input_diff": f"{input_diff:016x}",
        "output_diff": f"{output_diff:016x}",
        "samples": total,
        "matches": matches,
        "probability": p,
        "probability_log2": (math.log2(p) if p > 0 else None),
        "device": str(dev),
        "note": "fixed input/output differential estimate; includes multiple trails/clustering",
    }
