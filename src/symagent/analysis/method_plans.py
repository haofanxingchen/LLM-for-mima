"""Generic method-family planners for ciphers without a dedicated model.

These endpoints produce explicit, inspectable research plans (target rounds,
search boundary, cost assumptions and recommended engine).  They are not
characteristic searches and do not claim a verified trail; capabilities that
use this module carry ``status=implemented-planner`` and ``kind=method-plan``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from ..config import KB_DIR


def _meta(cipher: str) -> Dict[str, Any]:
    slug = cipher.lower()
    for path in sorted((KB_DIR / "ciphers").glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        row = doc.get("cipher") or {}
        if str(row.get("slug") or "").lower() == slug:
            return dict(row)
    return {"slug": slug}


def plan(cipher: str, method: str, rounds: Optional[int] = None,
         **kwargs: Any) -> Dict[str, Any]:
    method = method.lower()
    meta = _meta(cipher)
    slug = str(meta.get("slug") or cipher).lower()
    block_bits = int(meta.get("block_bits") or 0) or 64
    key_bits = int(meta.get("key_bits") or 0) or block_bits
    total_rounds = int(meta.get("rounds") or 0)
    target_rounds = int(rounds or kwargs.get("max_rounds") or 1)
    structure = str(meta.get("structure") or "unknown")
    family = str(meta.get("family") or "unknown")
    is_arx = "arx" in structure.lower() or slug in {"tea", "xtea", "hight", "lea", "sparkx", "cham", "sparx", "alzette", "chacha20", "salsa20"}
    engine = "cpsat-arx-linear" if is_arx else ("generic-boolean-linear" if family in ("stream", "permutation") else "cpsat-linear")

    base: Dict[str, Any] = {
        "cipher": slug,
        "method": method,
        "kind": "method-plan",
        "status": "heuristic",
        "rounds": target_rounds,
        "total_rounds": total_rounds,
        "block_bits": block_bits,
        "key_bits": key_bits,
        "structure": structure,
        "family": family,
        "probability_log2": None,
        "input_diff": None,
        "output_diff": None,
        "input_mask": None,
        "output_mask": None,
        "trail": [],
        "verified": False,
        "verification": {
            "ok": False,
            "level": "planning-only",
            "message": "generic method planner; no cipher-specific trail or proof is computed",
        },
        "model_boundary": "planning layer only; no cipher-specific characteristic/proof computed",
        "message": "generic method-family planner; use a dedicated model for verified trails",
        "assumptions": [],
        "notes": [],
    }
    if method == "linear":
        base.update({
            "recommended_engine": engine,
            "target_rounds": target_rounds,
            "recommended_method": "linear",
            "planned_masks": "to be found by a dedicated LAT/ARX-linear model",
            "assumptions": [
                "single linear trail approximation",
                "linear masks propagate through XOR/rotations; modular additions use linear-correlation carry automaton",
            ],
        })
    elif method == "integral":
        active = min(8, max(1, block_bits // 16))
        base.update({
            "active_bits": list(range(active)),
            "data_log2": active,
            "assumptions": [
                "balanced-bit integral test with 2^active chosen plaintexts",
                "algebraic degree growth must be checked with a division-property or empirical model",
            ],
            "message": "generic integral planner; balance is not proven",
        })
    elif method == "impossible-differential":
        base.update({
            "search_strategy": "miss-in-the-middle differential search",
            "planned_rounds": target_rounds,
            "assumptions": [
                "nonzero input difference with zero output difference over the target rounds",
                "round split must be verified by a dedicated differential/contradiction model",
            ],
            "message": "generic impossible-differential planner; contradiction is not proven",
        })
    elif method in ("boomerang", "rectangle"):
        upper = max(1, target_rounds // 2)
        lower = max(1, target_rounds - upper)
        base.update({
            "upper_rounds": upper,
            "lower_rounds": lower,
            "boomerang_log2": None,
            "quartets_log2": None,
            "data_log2": None,
            "assumptions": [
                "upper differential p and lower differential q must share a middle difference",
                "basic boomerang estimate p^2 q^2; switch property not proven",
            ],
            "message": "generic boomerang planner; upper/lower trails not computed",
        })
    elif method == "differential-linear":
        dr = max(1, target_rounds // 2)
        lr = max(1, target_rounds - dr)
        base.update({
            "differential_rounds": dr,
            "linear_rounds": lr,
            "dl_correlation_log2": None,
            "data_log2": None,
            "assumptions": [
                "differential probability p over first dr rounds",
                "linear correlation c over last lr rounds",
                "DL correlation ~= p*c; independence/switch assumptions not proven",
            ],
            "message": "generic differential-linear planner; both trails not computed",
        })
    elif method == "key-recovery":
        recovery_rounds = int(kwargs.get("recovery_rounds") or max(1, target_rounds))
        guessed = min(key_bits, max(8, block_bits // 4))
        base.update({
            "distinguisher_rounds": target_rounds,
            "recovery_rounds": recovery_rounds,
            "total_attack_rounds": target_rounds + recovery_rounds,
            "guessed_key_bits": guessed,
            "brute_force_log2": float(key_bits),
            "gain_bits": 0.0,
            "verdict": "planning_only",
            "assumptions": [
                "generic guessed-key budget; actual active recovery S-boxes/round keys must come from a dedicated trail",
                "key schedule sharing and filtering are not modelled",
            ],
            "message": "generic key-recovery planner; no cipher-specific cost estimate",
        })
    elif method == "hash-differential":
        base.update({
            "message": "generic hash-differential planner; use hash-diff or message-modification for a concrete experiment",
        })
    else:
        base.update({
            "planning_note": f"no dedicated {method} model; generic planning fallback",
        })
    return base
