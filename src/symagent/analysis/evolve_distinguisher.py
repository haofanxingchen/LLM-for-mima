"""AlphaEvolve / EvoCrypto-Inspired Evolutionary Distinguisher Discovery Engine.

Directly addresses the P2 research-loop roadmap (``teacher-kb-gaps.md`` §6 #11):
evolves candidate differential-linear distinguishers ``(input_diff, output_mask)``
over reduced-round symmetric ciphers via population search (mutation, rotation,
crossover, and single-bit output-mask greedy selection) while enforcing a strict
**independent fresh-key held-out verification gate** (zero selection-bias leakage).

Supported ciphers: ``speck32``, ``present``, ``gift``, ``skinny``, ``midori``,
``led``, ``prince``, ``rectangle``, ``siphash``.
"""

from __future__ import annotations

import math
import random
import time
from typing import Any, Callable, Dict, List, Tuple

from ..ciphers import siphash as _siphash
from . import blind_bench
from .spn_ciphers import ALL_SPN_SPECS


def _make_oracle(cipher: str, rounds: int) -> Tuple[int, Callable[[random.Random, int], int]]:
    """Return ``(block_bits, sample_xor_diff(rng, input_diff) -> output_diff)`` under a fresh random key."""
    slug = str(cipher or "speck32").strip().lower()
    if slug in ("speck", "speck32", "speck32/64"):
        def _speck_diff(rng: random.Random, din: int) -> int:
            rks = [rng.randrange(1 << 16) for _ in range(rounds)]
            p0 = rng.randrange(1 << 32)
            c0 = blind_bench._eval_speck32_rounds(p0, rks, rounds)
            c1 = blind_bench._eval_speck32_rounds(p0 ^ din, rks, rounds)
            return c0 ^ c1

        return 32, _speck_diff

    if slug == "siphash":
        def _sip_diff(rng: random.Random, din: int) -> int:
            s0 = [rng.randrange(1 << 64) for _ in range(4)]
            s1 = list(s0)
            s1[3] ^= din & _siphash.MASK64
            for _ in range(rounds):
                _siphash.sipround(s0)
                _siphash.sipround(s1)
            t0 = (s0[0] ^ s0[1] ^ s0[2] ^ s0[3]) & _siphash.MASK64
            t1 = (s1[0] ^ s1[1] ^ s1[2] ^ s1[3]) & _siphash.MASK64
            return t0 ^ t1

        return 64, _sip_diff

    if slug in ALL_SPN_SPECS:
        spec = ALL_SPN_SPECS[slug]
        bits = spec.block_bits
        mask = (1 << bits) - 1

        def _spn_diff(rng: random.Random, din: int) -> int:
            rks = [rng.randrange(1 << bits) for _ in range(rounds)]
            p0 = rng.randrange(1 << bits)
            c0 = blind_bench._eval_spn_rounds(spec, p0, rks, rounds)
            c1 = blind_bench._eval_spn_rounds(spec, (p0 ^ din) & mask, rks, rounds)
            return c0 ^ c1

        return bits, _spn_diff

    choices = sorted(list(ALL_SPN_SPECS) + ["speck32", "siphash"])
    raise ValueError(f"unsupported cipher for evolutionary distinguisher: {cipher} (choices: {', '.join(choices)})")


def _eval_candidate(
    oracle: Callable[[random.Random, int], int],
    bits: int,
    din: int,
    samples: int,
    rng: random.Random,
    fixed_mask: int = 0,
) -> Tuple[int, float, float]:
    """Evaluate ``din`` on ``samples`` fresh-key pairs.

    If ``fixed_mask == 0``, scans all ``bits`` single-bit output masks in one pass
    and returns ``(best_mask, abs_bias, signed_bias)``; otherwise evaluates ``fixed_mask``.
    """
    if fixed_mask:
        zeros = 0
        for _ in range(samples):
            dy = oracle(rng, din)
            if ((dy & fixed_mask).bit_count() & 1) == 0:
                zeros += 1
        signed = (zeros / float(samples)) - 0.5
        return fixed_mask, abs(signed), signed

    zero_counts = [0] * bits
    for _ in range(samples):
        dy = oracle(rng, din)
        for b in range(bits):
            if ((dy >> b) & 1) == 0:
                zero_counts[b] += 1
    best_b = 0
    best_abs = -1.0
    best_signed = 0.0
    inv_n = 1.0 / float(samples)
    for b in range(bits):
        s = zero_counts[b] * inv_n - 0.5
        a = abs(s)
        if a > best_abs:
            best_abs = a
            best_signed = s
            best_b = b
    return 1 << best_b, best_abs, best_signed


def _mutate_diff(din: int, bits: int, rng: random.Random) -> int:
    """Apply cryptanalysis-aware mutation (bit-flip, cyclic shift, or nibble/word shift)."""
    mask = (1 << bits) - 1
    mode = rng.randrange(4)
    if mode == 0:
        # Single-bit flip
        cand = din ^ (1 << rng.randrange(bits))
    elif mode == 1:
        # Cyclic bit rotation (aligned with ARX rotations)
        rot = rng.choice([1, 2, 3, 4, 7, 8, 16]) % bits
        cand = ((din << rot) | (din >> (bits - rot))) & mask
    elif mode == 2:
        # Swap a 1-bit to a nearby bit position
        cand = (din ^ (1 << rng.randrange(bits)) ^ (1 << rng.randrange(bits))) & mask
    else:
        # Fresh sparse 1-bit or 2-bit injection (exploration)
        cand = 1 << rng.randrange(bits)
        if rng.random() < 0.35:
            cand ^= 1 << rng.randrange(bits)
    return cand if cand != 0 else (1 << rng.randrange(bits))


def evolve_differential_linear(
    cipher: str = "speck32",
    rounds: int = 3,
    *,
    population_size: int = 12,
    generations: int = 4,
    eval_samples: int = 256,
    heldout_samples: int = 2048,
    seed: int = 42,
) -> Dict[str, Any]:
    """Evolve a differential-linear distinguisher and verify on an independent fresh-key held-out set."""
    t0 = time.time()
    bits, oracle = _make_oracle(cipher, int(rounds))
    disc_rng = random.Random(int(seed))
    mask_all = (1 << bits) - 1

    # Seed initial population with diverse 1-bit / 2-bit differences (including MSB/LSB/word-boundaries)
    pop: List[int] = []
    anchors = [1, 1 << (bits - 1), 1 << (bits // 2), 1 << (bits // 2 - 1), 0xF & mask_all]
    for a in anchors:
        if a and a not in pop:
            pop.append(a)
    while len(pop) < int(population_size):
        cand = 1 << disc_rng.randrange(bits)
        if disc_rng.random() < 0.3:
            cand ^= 1 << disc_rng.randrange(bits)
        if cand and cand not in pop:
            pop.append(cand)

    history: List[Dict[str, Any]] = []
    best_overall: Tuple[float, float, int, int] = (-1.0, 0.0, pop[0], 1)  # (abs_bias, signed, din, mask)
    seen_evals: Dict[int, Tuple[int, float, float]] = {}

    for gen in range(int(generations)):
        scored: List[Tuple[float, float, int, int]] = []
        for din in pop:
            if din not in seen_evals:
                seen_evals[din] = _eval_candidate(oracle, bits, din, int(eval_samples), disc_rng)
            out_m, abs_b, signed_b = seen_evals[din]
            scored.append((abs_b, signed_b, din, out_m))
        scored.sort(key=lambda item: item[0], reverse=True)
        if scored[0][0] > best_overall[0]:
            best_overall = scored[0]
        history.append({
            "generation": gen,
            "best_abs_bias": round(scored[0][0], 5),
            "mean_top4_bias": round(sum(s[0] for s in scored[:4]) / float(min(4, len(scored))), 5),
            "best_input_diff_hex": hex(scored[0][2]),
            "best_output_mask_hex": hex(scored[0][3]),
        })
        # Reproduce next generation: keep top elites + mutated & crossed-over children
        elites = [s[2] for s in scored[: max(2, int(population_size) // 3)]]
        next_pop = list(elites)
        attempts = 0
        while len(next_pop) < int(population_size) and attempts < int(population_size) * 10:
            attempts += 1
            if disc_rng.random() < 0.3 and len(elites) >= 2:
                p1, p2 = disc_rng.sample(elites, 2)
                cut = disc_rng.randrange(1, bits)
                low_mask = (1 << cut) - 1
                child = ((p1 & low_mask) | (p2 & ~low_mask)) & mask_all
                if child == 0:
                    child = _mutate_diff(p1, bits, disc_rng)
            else:
                parent = disc_rng.choice(elites)
                child = _mutate_diff(parent, bits, disc_rng)
            if child != 0 and child not in next_pop:
                next_pop.append(child)
        pop = next_pop

    # Independent fresh-key held-out verification gate (strictly disjoint RNG stream!)
    held_rng = random.Random(int(seed) + 99991)
    best_disc_abs, best_disc_signed, best_din, best_omask = best_overall
    _, held_abs, held_signed = _eval_candidate(
        oracle, bits, best_din, int(heldout_samples), held_rng, fixed_mask=best_omask
    )
    held_corr = 2.0 * held_signed
    # Two-sided binomial z-score against uniform p=0.5 (sigma = 0.5 / sqrt(N))
    z_score = 2.0 * held_abs * math.sqrt(float(heldout_samples))
    sign_consistent = (held_signed * best_disc_signed) > 0 if best_disc_abs > 0.05 else True
    significant = bool(z_score >= 5.0 and sign_consistent)

    return {
        "cipher": str(cipher).lower(),
        "method": "evolutionary-dl-discovery",
        "rounds": int(rounds),
        "block_bits": bits,
        "generations": int(generations),
        "population_size": int(population_size),
        "unique_candidates_evaluated": len(seen_evals),
        "best_input_diff_hex": hex(best_din),
        "best_output_mask_hex": hex(best_omask),
        "discovery_abs_bias": round(best_disc_abs, 5),
        "heldout_samples": int(heldout_samples),
        "heldout_abs_bias": round(held_abs, 5),
        "heldout_signed_corr": round(held_corr, 5),
        "heldout_z_score": round(z_score, 2),
        "sign_consistent": sign_consistent,
        "generation_history": history,
        "verified": significant,
        "elapsed_seconds": round(time.time() - t0, 4),
    }
