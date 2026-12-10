from __future__ import annotations

from typing import Any, Dict, List

from . import present_diff


def methods() -> List[Dict[str, str]]:
    return [
        {
            "cipher": "present",
            "method": "differential",
            "engine": "sat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "XOR differential characteristic search via weighted partial MaxSAT (PySAT/RC2).",
        },
        {
            "cipher": "present",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Independent OR-Tools CP-SAT model over the same DDT/pLayer encoding; used for cross-checking.",
        },
        {
            "cipher": "present",
            "method": "differential",
            "engine": "milp",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Transition-selector MILP over the PRESENT DDT (OR-Tools SCIP/CBC); exact but slower than CP-SAT on longer trails.",
        },
        {
            "cipher": "present",
            "method": "differential",
            "engine": "smt",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Z3 Optimize model over the same PRESENT DDT/pLayer encoding; third independent backend for cross-checking.",
        },
        {
            "cipher": "present",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Linear characteristic search using the LAT and pLayer; CP-SAT with independent correlation verification.",
        },
        {
            "cipher": "gift",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "GIFT-64 differential characteristic search over its DDT and PermBits, with independent verification.",
        },
        {
            "cipher": "gift",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "GIFT-64 linear characteristic search over its LAT and PermBits, with independent correlation verification.",
        },
        {
            "cipher": "sm4",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "SM4 differential characteristic search: exact 8-bit DDT selectors, 32-bit linear layer, CP-SAT.",
        },
        {
            "cipher": "simon",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Bit-level SIMON active-AND differential characteristic search via CP-SAT; verified structurally, not a key-recovery attack.",
        },
        {
            "cipher": "speck",
            "method": "differential",
            "engine": "arx-dp-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Exact modular-addition differential probability (carry DP) + stochastic beam search for SPECK trails.",
        },
        {
            "cipher": "aes",
            "method": "differential",
            "engine": "planned",
            "objective": "active",
            "status": "planned",
            "description": "AES active S-box / wide-trail search.",
        },
    ]


def run_search(cipher: str, method: str, rounds: int, objective: str = "weight",
               timeout: float = 60.0, **kwargs: Any) -> Dict[str, Any]:
    cipher = cipher.lower()
    method = method.lower()
    engine = str(kwargs.pop("engine", "auto")).lower()
    if cipher == "present" and method == "differential":
        if engine == "auto" and (kwargs.get("input_diff") or kwargs.get("output_diff")):
            engine = "cpsat"
        if engine in ("smt", "z3"):
            from . import present_smt

            def _mask(value):
                if value in (None, ""):
                    return None
                return int(value, 16) if isinstance(value, str) else int(value)

            return present_smt.search(
                rounds,
                objective=objective,
                timeout=timeout,
                verbose=int(kwargs.pop("verbose", 0)),
                input_diff=_mask(kwargs.pop("input_diff", None)),
                output_diff=_mask(kwargs.pop("output_diff", None)),
            ).as_dict()
        if engine in ("milp", "scip", "cbc"):
            from . import present_milp

            def _mask(value):
                if value in (None, ""):
                    return None
                return int(value, 16) if isinstance(value, str) else int(value)

            solver_name = "CBC" if engine == "cbc" else "SCIP"
            return present_milp.search(
                rounds,
                objective=objective,
                timeout=timeout,
                verbose=int(kwargs.pop("verbose", 0)),
                input_diff=_mask(kwargs.pop("input_diff", None)),
                output_diff=_mask(kwargs.pop("output_diff", None)),
                solver_name=solver_name,
            ).as_dict()
        if engine in ("cpsat", "cp-sat", "ortools"):
            from . import present_cpsat

            def _mask(value):
                if value in (None, ""):
                    return None
                return int(value, 16) if isinstance(value, str) else int(value)

            return present_cpsat.search(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_diff=_mask(kwargs.pop("input_diff", None)),
                output_diff=_mask(kwargs.pop("output_diff", None)),
            ).as_dict()
        if engine not in ("auto", "sat", "pysat", "rc2", "maxsat"):
            raise NotImplementedError(f"unsupported PRESENT engine: {engine}")
        fixed_input = kwargs.pop("input_diff", None)
        fixed_output = kwargs.pop("output_diff", None)
        if fixed_input or fixed_output:
            raise NotImplementedError("fixed input/output differences require --engine cpsat")
        return present_diff.search(rounds, objective=objective, timeout=timeout, **kwargs).as_dict()
    if cipher == "present" and method == "linear":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported PRESENT linear engine: {engine}")
        from . import present_linear

        return present_linear.search(
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
        )
    if cipher == "gift" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported GIFT engine: {engine}")
        from . import gift_diff

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = gift_diff.search(
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return result.as_dict()
    if cipher == "gift" and method == "linear":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported GIFT linear engine: {engine}")
        from . import gift_linear

        return gift_linear.search(
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
        )
    if cipher == "sm4" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported SM4 engine: {engine}")
        from . import sm4_diff

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = sm4_diff.search(
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        data = result.as_dict()
        verification = sm4_diff.verify_trail(result.trail)
        data["verification"] = verification
        data["verified"] = bool(verification.get("ok"))
        return data
    if cipher == "simon" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported SIMON engine: {engine}")
        from . import simon_diff

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        variant = kwargs.pop("variant", None)
        word_bits = int(kwargs.pop("word_bits", 0) or 0)
        if not word_bits and variant:
            import re
            match = re.search(r"SIMON(\d+)/(\d+)", str(variant).replace(" ", ""), re.I)
            if match:
                word_bits = int(match.group(1)) // 2
        result = simon_diff.search(
            rounds,
            word_bits=word_bits or 16,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
            variant=variant,
        )
        data = result.as_dict()
        verification = simon_diff.verify_trail(result.trail, result.word_bits)
        data["verification"] = verification
        data["verified"] = bool(verification.get("ok"))
        return data
    if cipher == "speck" and method == "differential":
        from . import arx

        variant = kwargs.pop("variant", None) or "SPECK32/64"
        result = arx.beam_search_speck(
            variant,
            rounds,
            beam_width=int(kwargs.pop("beam_width", 20)),
            candidates=int(kwargs.pop("candidates", 80)),
            seed=int(kwargs.pop("seed", 0)),
        )
        data = result.as_dict()
        verification = arx.verify_speck_trail(result.trail, result.word_bits)
        data["verification"] = verification
        data["verified"] = bool(verification.get("ok"))
        return data
    raise NotImplementedError(
        f"search '{method}' for '{cipher}' is not implemented yet; "
        f"see `symagent methods` for the current matrix"
    )
