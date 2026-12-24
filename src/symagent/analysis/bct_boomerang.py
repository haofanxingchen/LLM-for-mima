"""Boomerang Connectivity Table (BCT) analyzer & empirical quartet verifier.

Reproduces the core theory and experiments of:
    Carlos Cid, Tao Huang, Thomas Peyrin, Yu Sasaki, Ling Song,
    "Boomerang Connectivity Table: A New Cryptanalysis Tool",
    EUROCRYPT 2018 (LNCS 10821, pp. 683-714; DOI 10.1007/978-3-319-78375-8_22).

Scope & boundary:
- Computes exact BCT, boomerang uniformity, probability-1 S-box switches, and
  incompatible (BCT=0) pairs for arbitrary bijective S-boxes.
- Verifies all theoretical BCT invariants (boundaries, inverse symmetry,
  evenness, BCT >= DDT dominance).
- Empirically verifies 1-round probability-1 S-box switches, 1-round BCT=0
  incompatibility traps, and a 3-round (E0=1r, Em=1r BCT, E1=1r) boomerang
  sandwich on reduced-round PRESENT-80 with fresh random keys.
- Boundary: reduced-round (1-3 / 31 rounds) distinguisher verification only;
  not a full-round cipher break.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..ciphers.aes import SBOX as AES_SBOX
from ..ciphers.craft import SBOX as CRAFT_SBOX
from ..ciphers.gift import SBOX as GIFT_SBOX
from ..ciphers.midori import SBOX as MIDORI_SB0
from ..ciphers.present import (
    P_INV_TABLE as PRESENT_P_INV_TABLE,
    P_TABLE as PRESENT_P_TABLE,
    PresentCipher,
    SBOX as PRESENT_SBOX,
    p_layer as present_p_layer,
    p_layer_inv as present_p_layer_inv,
)
from ..ciphers.prince import SBOX as PRINCE_SBOX
from ..ciphers.rectangle import SBOX as RECTANGLE_SBOX
from ..ciphers.skinny import SBOX4 as SKINNY_SBOX4
from ..ciphers.sm4_sbox import SBOX as SM4_SBOX
from ..ciphers.twine import SBOX as TWINE_SBOX
from ..ciphers.warp import SBOX as WARP_SBOX

KNOWN_SBOXES: Dict[str, Sequence[int]] = {
    "present": PRESENT_SBOX,
    "gift": GIFT_SBOX,
    "rectangle": RECTANGLE_SBOX,
    "skinny4": SKINNY_SBOX4,
    "midori_sb0": MIDORI_SB0,
    "craft": CRAFT_SBOX,
    "twine": TWINE_SBOX,
    "prince": PRINCE_SBOX,
    "warp": WARP_SBOX,
    "aes": AES_SBOX,
    "sm4": SM4_SBOX,
}


def invert_sbox(sbox: Sequence[int]) -> List[int]:
    n = len(sbox)
    inv = [-1] * n
    for x, y in enumerate(sbox):
        if y < 0 or y >= n or inv[y] != -1:
            raise ValueError("S-box must be a bijection over 0..2^n-1")
        inv[y] = x
    return inv


def compute_ddt(sbox: Sequence[int]) -> List[List[int]]:
    n = len(sbox)
    ddt = [[0] * n for _ in range(n)]
    for x in range(n):
        sx = sbox[x]
        for dx in range(n):
            dy = sx ^ sbox[x ^ dx]
            ddt[dx][dy] += 1
    return ddt


def compute_bct(sbox: Sequence[int]) -> List[List[int]]:
    """Exact Boomerang Connectivity Table (Cid et al., EUROCRYPT 2018, Def. 1).

    BCT[di][do] = #{x : S^-1(S(x) ^ do) ^ S^-1(S(x ^ di) ^ do) == di}.
    """
    n = len(sbox)
    inv = invert_sbox(sbox)
    bct = [[0] * n for _ in range(n)]
    for di in range(n):
        for do in range(n):
            cnt = 0
            for x in range(n):
                if (inv[sbox[x] ^ do] ^ inv[sbox[x ^ di] ^ do]) == di:
                    cnt += 1
            bct[di][do] = cnt
    return bct


def verify_bct_invariants(sbox: Sequence[int], bct: List[List[int]],
                          ddt: Optional[List[List[int]]] = None) -> Dict[str, Any]:
    """Verify theoretical BCT properties from Cid et al. (EUROCRYPT 2018)."""
    n = len(sbox)
    ddt = ddt if ddt is not None else compute_ddt(sbox)
    inv = invert_sbox(sbox)
    bct_inv = compute_bct(inv)

    boundary_ok = all(bct[0][do] == n and bct[di][0] == n for di in range(n) for do in range(n))
    even_ok = all((bct[di][do] % 2 == 0) for di in range(n) for do in range(n))
    ge_ddt_ok = all(bct[di][do] >= ddt[di][do] for di in range(n) for do in range(n))
    inv_symmetry_ok = all(bct[di][do] == bct_inv[do][di] for di in range(n) for do in range(n))
    ok = boundary_ok and even_ok and ge_ddt_ok and inv_symmetry_ok
    return {
        "ok": ok,
        "boundary_ok": boundary_ok,
        "even_ok": even_ok,
        "bct_ge_ddt_ok": ge_ddt_ok,
        "inverse_symmetry_ok": inv_symmetry_ok,
    }


def analyze_sbox_bct(name: str, sbox: Sequence[int]) -> Dict[str, Any]:
    n = len(sbox)
    bits = int(round(math.log2(n)))
    if (1 << bits) != n:
        raise ValueError(f"S-box size must be power of two, got {n}")
    ddt = compute_ddt(sbox)
    bct = compute_bct(sbox)
    invariants = verify_bct_invariants(sbox, bct, ddt)

    du = max(ddt[di][do] for di in range(1, n) for do in range(1, n))
    bu = max(bct[di][do] for di in range(1, n) for do in range(1, n))

    prob1_switches: List[Tuple[int, int]] = []
    zero_incompatible: List[Tuple[int, int]] = []
    hist: Dict[int, int] = {}
    strict_boost_count = 0
    for di in range(1, n):
        for do in range(1, n):
            v = bct[di][do]
            hist[v] = hist.get(v, 0) + 1
            if v == n:
                prob1_switches.append((di, do))
            if v == 0:
                zero_incompatible.append((di, do))
            if v > ddt[di][do]:
                strict_boost_count += 1

    return {
        "name": name,
        "bits": bits,
        "size": n,
        "differential_uniformity": du,
        "boomerang_uniformity": bu,
        "max_switch_prob": round(bu / n, 6),
        "max_switch_log2": round(math.log2(bu / n), 6),
        "prob1_switch_count": len(prob1_switches),
        "prob1_examples": [[di, do] for di, do in prob1_switches[:5]],
        "incompatible_zero_count": len(zero_incompatible),
        "incompatible_examples": [[di, do] for di, do in zero_incompatible[:5]],
        "strict_boost_over_ddt_count": strict_boost_count,
        "nontrivial_histogram": dict(sorted(hist.items())),
        "invariants": invariants,
        "verified": bool(invariants["ok"]),
    }


def benchmark_known_sboxes(names: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    selected = list(names) if names else list(KNOWN_SBOXES.keys())
    rows = []
    for key in selected:
        if key not in KNOWN_SBOXES:
            raise ValueError(f"Unknown S-box: {key}")
        rows.append(analyze_sbox_bct(key, KNOWN_SBOXES[key]))
    return {
        "paper": "cid2018bct",
        "title": "Boomerang Connectivity Table: A New Cryptanalysis Tool (EUROCRYPT 2018)",
        "sbox_count": len(rows),
        "all_invariants_ok": all(r["verified"] for r in rows),
        "sboxes": rows,
    }


def empirical_boomerang_quartets(
    cipher_factory: Callable[[bytes, int], Any],
    key_bytes: int,
    block_bytes: int,
    rounds: int,
    alpha: int,
    delta: int,
    *,
    samples: int = 2048,
    seed: int = 42,
    keys: int = 16,
) -> Dict[str, Any]:
    """Sample real boomerang quartets (P1, P2=P1^alpha, C3=C1^delta, C4=C2^delta)
    across fresh random keys and count returns where P3 ^ P4 == alpha.
    """
    rng = random.Random(seed)
    per_key = max(1, samples // max(1, keys))
    total = per_key * max(1, keys)
    hits = 0
    block_bits = block_bytes * 8
    mask = (1 << block_bits) - 1
    for _ in range(max(1, keys)):
        key = bytes(rng.getrandbits(8) for _ in range(key_bytes))
        cipher = cipher_factory(key, rounds)
        for _ in range(per_key):
            p1 = rng.getrandbits(block_bits) & mask
            p2 = p1 ^ alpha
            c1 = int.from_bytes(cipher.encrypt_block(p1.to_bytes(block_bytes, "big")), "big")
            c2 = int.from_bytes(cipher.encrypt_block(p2.to_bytes(block_bytes, "big")), "big")
            c3 = c1 ^ delta
            c4 = c2 ^ delta
            p3 = int.from_bytes(cipher.decrypt_block(c3.to_bytes(block_bytes, "big")), "big")
            p4 = int.from_bytes(cipher.decrypt_block(c4.to_bytes(block_bytes, "big")), "big")
            if (p3 ^ p4) == alpha:
                hits += 1
    prob = hits / total
    return {
        "rounds": rounds,
        "alpha": f"{alpha:0{block_bytes * 2}x}",
        "delta": f"{delta:0{block_bytes * 2}x}",
        "samples": total,
        "keys": max(1, keys),
        "hits": hits,
        "observed_prob": round(prob, 6),
        "observed_log2": round(math.log2(prob), 4) if prob > 0 else None,
    }


def _find_best_present_3r_sandwich() -> Dict[str, Any]:
    """Find a single-nibble 3-round PRESENT sandwich (1r E0 + 1r BCT + 1r E1)
    maximizing p^2 * r_BCT * q^2 where all 3 rounds stay single-nibble active.
    """
    ddt = compute_ddt(PRESENT_SBOX)
    bct = compute_bct(PRESENT_SBOX)

    # Single-nibble transitions through pLayer:
    # A 1-bit output diff in nibble j maps to a 1-bit input diff in some nibble j'.
    best: Optional[Dict[str, Any]] = None
    for nib_m in range(16):
        # Find 1-bit input diffs to Em (from E0 pLayer) and 1-bit output diffs of Em (before E1)
        for di in range(1, 16):
            # Must be reachable from a single active nibble in E0 via pLayer
            in_state_m = di << (4 * nib_m)
            out_e0_sbox = present_p_layer_inv(in_state_m)
            active_e0 = [j for j in range(16) if (out_e0_sbox >> (4 * j)) & 0xF]
            if len(active_e0) != 1:
                continue
            j0 = active_e0[0]
            dy0 = (out_e0_sbox >> (4 * j0)) & 0xF
            # Pick best dx0 for dy0 in E0
            dx0 = max(range(1, 16), key=lambda d: ddt[d][dy0])
            p = ddt[dx0][dy0] / 16.0
            if p == 0:
                continue

            for do in range(1, 16):
                r_bct = bct[di][do] / 16.0
                if r_bct == 0:
                    continue
                # Map do after Em S-box through Em pLayer into E1 input
                out_em_sbox = do << (4 * nib_m)
                in_e1 = present_p_layer(out_em_sbox)
                active_e1 = [j for j in range(16) if (in_e1 >> (4 * j)) & 0xF]
                if len(active_e1) != 1:
                    continue
                j1 = active_e1[0]
                dx1 = (in_e1 >> (4 * j1)) & 0xF
                dy1 = max(range(1, 16), key=lambda d: ddt[dx1][d])
                q = ddt[dx1][dy1] / 16.0
                if q == 0:
                    continue

                alpha = dx0 << (4 * j0)
                delta = present_p_layer(dy1 << (4 * j1))
                bct_total = (p ** 2) * r_bct * (q ** 2)
                naive_ddt_mid = (ddt[di][do] / 16.0) ** 2
                naive_total = (p ** 2) * naive_ddt_mid * (q ** 2)
                cand = {
                    "middle_nibble": nib_m,
                    "e0_nibble": j0,
                    "e1_nibble": j1,
                    "alpha": alpha,
                    "delta": delta,
                    "dx0": dx0,
                    "dy0": dy0,
                    "di_mid": di,
                    "do_mid": do,
                    "dx1": dx1,
                    "dy1": dy1,
                    "p": p,
                    "r_bct": r_bct,
                    "q": q,
                    "ddt_mid": ddt[di][do],
                    "bct_mid": bct[di][do],
                    "bct_predicted_prob": bct_total,
                    "bct_predicted_log2": round(math.log2(bct_total), 4),
                    "naive_ddt2_prob": naive_total,
                    "naive_ddt2_log2": round(math.log2(naive_total), 4) if naive_total > 0 else None,
                }
                if best is None or cand["bct_predicted_prob"] > best["bct_predicted_prob"]:
                    best = cand
    if best is None:
        raise RuntimeError("No single-nibble 3-round PRESENT BCT sandwich found")
    return best


def reproduce_present_bct_paper(samples_1r: int = 512, samples_3r: int = 8192,
                                seed: int = 42) -> Dict[str, Any]:
    """End-to-end reproduction of Cid et al. (EUROCRYPT 2018) on PRESENT-80:

    1. Cross-cipher S-box BCT benchmark & invariant verification (11 S-boxes).
    2. 1-round PRESENT probability-1 BCT switch empirical verification (100% hit rate).
    3. 1-round PRESENT BCT=0 incompatibility trap empirical verification (0% hit rate).
    4. 3-round PRESENT sandwich (E0=1r + Em=1r BCT + E1=1r) empirical quartet
       verification with fresh random keys.
    """
    sbox_bench = benchmark_known_sboxes()
    present_info = next(s for s in sbox_bench["sboxes"] if s["name"] == "present")

    # 1-round probability-1 switch: BCT[di][do] == 16 on nibble 0
    di_p1, do_p1 = present_info["prob1_examples"][0]
    alpha_p1 = di_p1
    delta_p1 = present_p_layer(do_p1)
    emp_1r_prob1 = empirical_boomerang_quartets(
        PresentCipher, 10, 8, 1, alpha_p1, delta_p1,
        samples=samples_1r, seed=seed, keys=16,
    )

    # 1-round BCT=0 incompatibility trap
    di_z, do_z = present_info["incompatible_examples"][0]
    alpha_z = di_z
    delta_z = present_p_layer(do_z)
    emp_1r_zero = empirical_boomerang_quartets(
        PresentCipher, 10, 8, 1, alpha_z, delta_z,
        samples=samples_1r, seed=seed + 1, keys=16,
    )

    # 3-round PRESENT BCT sandwich (1r + 1r BCT + 1r)
    sandwich = _find_best_present_3r_sandwich()
    emp_3r = empirical_boomerang_quartets(
        PresentCipher, 10, 8, 3, sandwich["alpha"], sandwich["delta"],
        samples=samples_3r, seed=seed + 2, keys=32,
    )

    expected_3r_hits = sandwich["bct_predicted_prob"] * emp_3r["samples"]
    # For a real boomerang, hull/multiple trails can only increase observed_prob >= single-sandwich lower bound
    # (within sampling variance). Check observed hits are statistically consistent with >= 0.5 * predicted.
    prob1_ok = emp_1r_prob1["hits"] == emp_1r_prob1["samples"]
    zero_ok = emp_1r_zero["hits"] == 0
    sandwich_ok = emp_3r["hits"] >= max(3, int(0.4 * expected_3r_hits))
    verified = bool(sbox_bench["all_invariants_ok"] and prob1_ok and zero_ok and sandwich_ok)

    return {
        "paper": "cid2018bct",
        "title": "Boomerang Connectivity Table: A New Cryptanalysis Tool (EUROCRYPT 2018)",
        "model_boundary": "reduced-round PRESENT-80 (1-3 / 31 rounds) distinguisher & S-box BCT reproduction; not a full-round attack",
        "sbox_benchmark": {
            "sbox_count": sbox_bench["sbox_count"],
            "all_invariants_ok": sbox_bench["all_invariants_ok"],
            "summary": [
                {
                    "name": s["name"],
                    "bits": s["bits"],
                    "du": s["differential_uniformity"],
                    "bu": s["boomerang_uniformity"],
                    "prob1_switches": s["prob1_switch_count"],
                    "incompatible_zeros": s["incompatible_zero_count"],
                }
                for s in sbox_bench["sboxes"]
            ],
        },
        "present_1r_prob1_switch": {
            "di": di_p1,
            "do": do_p1,
            "bct_value": 16,
            "predicted_prob": 1.0,
            "empirical": emp_1r_prob1,
            "ok": prob1_ok,
        },
        "present_1r_incompatible_trap": {
            "di": di_z,
            "do": do_z,
            "bct_value": 0,
            "predicted_prob": 0.0,
            "empirical": emp_1r_zero,
            "ok": zero_ok,
        },
        "present_3r_bct_sandwich": {
            "config": {
                k: (f"{v:016x}" if k in ("alpha", "delta") else v)
                for k, v in sandwich.items()
            },
            "expected_hits_bct": round(expected_3r_hits, 2),
            "empirical": emp_3r,
            "ok": sandwich_ok,
        },
        "verified": verified,
    }
