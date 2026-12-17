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
            "cipher": "present",
            "method": "integral",
            "engine": "empirical",
            "objective": "balanced",
            "status": "implemented-empirical",
            "description": "Empirical integral distinguisher evaluation with caller-specified active bits; validates the 5-round 4th-order and 7-round 16th-order PRESENT properties.",
        },
        {
            "cipher": "gift",
            "method": "integral",
            "engine": "empirical",
            "objective": "balanced",
            "status": "implemented-empirical",
            "description": "Empirical integral distinguisher evaluation for GIFT-64 with caller-specified active bits.",
        },
        {
            "cipher": "present",
            "method": "integral",
            "engine": "division-property",
            "objective": "balanced",
            "status": "implemented",
            "description": "Bit-based division-property search over PRESENT's 4-bit S-box and pLayer; reports output bits with no unit-vector division trail.",
        },
        {
            "cipher": "gift",
            "method": "integral",
            "engine": "division-property",
            "objective": "balanced",
            "status": "implemented",
            "description": "Bit-based division-property search over GIFT-64's 4-bit S-box and PermBits.",
        },
        {
            "cipher": "rectangle",
            "method": "integral",
            "engine": "division-property",
            "objective": "balanced",
            "status": "implemented",
            "description": "Bit-based division-property search over RECTANGLE's 4-bit S-box and ShiftRows.",
        },
        {
            "cipher": "present",
            "method": "differential-linear",
            "engine": "spn-beam",
            "objective": "correlation",
            "status": "implemented-heuristic",
            "description": "Differential-linear characteristic estimate from a PRESENT differential trail and a linear trail sharing a middle mask.",
        },
        {
            "cipher": "gift",
            "method": "differential-linear",
            "engine": "spn-beam",
            "objective": "correlation",
            "status": "implemented-heuristic",
            "description": "Differential-linear characteristic estimate for GIFT-64.",
        },
        {
            "cipher": "rectangle",
            "method": "differential-linear",
            "engine": "spn-beam",
            "objective": "correlation",
            "status": "implemented-heuristic",
            "description": "Differential-linear characteristic estimate for RECTANGLE.",
        },
        {
            "cipher": "present",
            "method": "boomerang",
            "engine": "spn-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Boomerang characteristic estimate from PRESENT upper/lower differential trails sharing a middle difference.",
        },
        {
            "cipher": "gift",
            "method": "boomerang",
            "engine": "spn-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Boomerang characteristic estimate for GIFT-64.",
        },
        {
            "cipher": "rectangle",
            "method": "boomerang",
            "engine": "spn-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Boomerang characteristic estimate for RECTANGLE.",
        },
        {
            "cipher": "present",
            "method": "key-recovery",
            "engine": "planner",
            "objective": "cost",
            "status": "implemented-planner",
            "description": "Conservative key-recovery cost plan from a PRESENT differential trail: active recovery S-boxes, guessed bits, data/time/memory.",
        },
        {
            "cipher": "gift",
            "method": "key-recovery",
            "engine": "planner",
            "objective": "cost",
            "status": "implemented-planner",
            "description": "Conservative key-recovery cost plan from a GIFT-64 differential trail.",
        },
        {
            "cipher": "rectangle",
            "method": "key-recovery",
            "engine": "planner",
            "objective": "cost",
            "status": "implemented-planner",
            "description": "Conservative key-recovery cost plan from a RECTANGLE differential trail.",
        },
        {
            "cipher": "present",
            "method": "impossible-differential",
            "engine": "cpsat-proof",
            "objective": "feasibility",
            "status": "implemented",
            "description": "Prove a fixed PRESENT input/output differential impossible via DDT/linear-layer CP-SAT infeasibility.",
        },
        {
            "cipher": "gift",
            "method": "impossible-differential",
            "engine": "cpsat-proof",
            "objective": "feasibility",
            "status": "implemented",
            "description": "Prove a fixed GIFT-64 input/output differential impossible via DDT/PermBits CP-SAT infeasibility.",
        },
        {
            "cipher": "rectangle",
            "method": "impossible-differential",
            "engine": "cpsat-proof",
            "objective": "feasibility",
            "status": "implemented",
            "description": "Prove a fixed RECTANGLE input/output differential impossible via DDT/ShiftRows CP-SAT infeasibility.",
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
            "cipher": "rectangle",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "RECTANGLE differential characteristic search over its 4-bit DDT and ShiftRows bit permutation; generic SPN IR.",
        },
        {
            "cipher": "skinny",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "SKINNY-64 differential characteristic search over SBOX4, ShiftRows and MixColumns; generic SPN IR.",
        },
        {
            "cipher": "led",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "LED differential characteristic search over SBOX4, ShiftRows and the MDS matrix; generic SPN IR.",
        },
        {
            "cipher": "midori",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "MIDORI-64 differential characteristic search over SBOX4, Shuffle and MixColumns; generic SPN IR with a final S-box-only round.",
        },
        {
            "cipher": "rectangle",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "RECTANGLE linear characteristic search over its LAT and ShiftRows transpose; generic SPN IR.",
        },
        {
            "cipher": "skinny",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "SKINNY-64 linear characteristic search over SBOX4 LAT, ShiftRows and MixColumns transpose; generic SPN IR.",
        },
        {
            "cipher": "led",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "LED linear characteristic search over SBOX4 LAT and the MDS transpose; generic SPN IR.",
        },
        {
            "cipher": "midori",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "MIDORI-64 linear characteristic search over SBOX4 LAT, Shuffle and MixColumns transpose; final S-box-only round supported.",
        },
        {
            "cipher": "twine",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "TWINE-80/128 differential characteristic search over the nibble GFN, S-box DDT and nibble permutation.",
        },
        {
            "cipher": "twine",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "TWINE-80/128 linear characteristic search over the nibble GFN, S-box LAT and nibble permutation.",
        },
        {
            "cipher": "lblock",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "LBlock-80 differential characteristic search over the 8 S-box DDTs, Feistel XOR and word rotation.",
        },
        {
            "cipher": "lblock",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "LBlock-80 linear characteristic search over the 8 S-box LATs, Feistel XOR and word rotation.",
        },
        {
            "cipher": "alzette",
            "method": "differential",
            "engine": "arx-dp-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Alzette ARX-box differential beam search with exact 32-bit modular-addition probabilities.",
        },
        {
            "cipher": "xoodoo",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Xoodoo 384-bit permutation differential search over 3-bit chi groups and theta/rho linear layer.",
        },
        {
            "cipher": "photon",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "PHOTON 144-bit permutation differential search over 4-bit S-box groups and the rotation/MDS linear layer.",
        },
        {
            "cipher": "prince",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "PRINCE layered differential search: forward S/M rounds 1-5 and the full 12-step core (S/S^-1, M/M'/M^-1).",
        },
        {
            "cipher": "ascon",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "Ascon 320-bit permutation differential search via explicit 5-bit S-box groups and GF(2) linear layer.",
        },
        {
            "cipher": "des",
            "method": "differential",
            "engine": "ddt-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "DES differential trail beam search with exact 6-bit S-box DDT, E expansion and P permutation.",
        },
        {
            "cipher": "craft",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "CRAFT differential characteristic search in y=M(x) space; linear-first round converted to S-then-linear.",
        },
        {
            "cipher": "piccolo",
            "method": "differential",
            "engine": "ddt-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "Piccolo-64 differential trail beam search with exact on-demand 16-bit F differential rows.",
        },
        {
            "cipher": "warp",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "WARP-128 differential characteristic search over its 32-nibble GFN, DDT and nibble permutation.",
        },
        {
            "cipher": "warp",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "WARP-128 linear characteristic search over its 32-nibble GFN, LAT and nibble permutation.",
        },
        {
            "cipher": "lea",
            "method": "differential",
            "engine": "arx-dp-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "LEA differential trail beam search with exact 32-bit modular-addition probabilities.",
        },
        {
            "cipher": "cham",
            "method": "differential",
            "engine": "arx-dp-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "CHAM-128 differential trail beam search with exact 32-bit modular-addition probabilities.",
        },
        {
            "cipher": "sparx",
            "method": "differential",
            "engine": "arx-dp-beam",
            "objective": "probability",
            "status": "implemented-heuristic",
            "description": "SPARX differential trail beam search over 16-bit ARX boxes and L2/L4 linear layers.",
        },
        {
            "cipher": "md5",
            "method": "hash-differential",
            "engine": "hashlib-sampling",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "Full-hash XOR-difference sampling for MD5; empirical baseline, not a compression-path collision search.",
        },
        {
            "cipher": "md5",
            "method": "message-modification",
            "engine": "python-md5-trace",
            "objective": "step-condition",
            "status": "implemented",
            "description": "MD5 single-step message-word solver over a pure-Python compression trace.",
        },
        {
            "cipher": "sha512",
            "method": "message-modification",
            "engine": "python-sha512-trace",
            "objective": "step-condition",
            "status": "implemented",
            "description": "SHA-512 single-step message-schedule word solver over a pure-Python compression trace.",
        },
        {
            "cipher": "sha256",
            "method": "message-modification",
            "engine": "python-sha256-trace",
            "objective": "step-condition",
            "status": "implemented",
            "description": "SHA-256 single-step message-schedule word solver over a pure-Python compression trace.",
        },
        {
            "cipher": "sha1",
            "method": "message-modification",
            "engine": "python-sha1-trace",
            "objective": "step-condition",
            "status": "implemented",
            "description": "SHA-1 single-step message-schedule word solver over a pure-Python compression trace.",
        },
        {
            "cipher": "sha1",
            "method": "hash-differential",
            "engine": "hashlib-sampling",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "Full-hash XOR-difference sampling for SHA-1; empirical baseline.",
        },
        {
            "cipher": "sm3",
            "method": "message-modification",
            "engine": "python-sm3-trace",
            "objective": "step-condition",
            "status": "implemented-partial",
            "description": "SM3 TT1 step solver for direct message words (steps 0..15); later schedule words are not yet supported.",
        },
        {
            "cipher": "sm3",
            "method": "hash-differential",
            "engine": "hashlib-sampling",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "Full-hash XOR-difference sampling for SM3; empirical baseline.",
        },
        {
            "cipher": "aes",
            "method": "differential",
            "engine": "cpsat-active",
            "objective": "active",
            "status": "implemented",
            "description": "AES active-byte / wide-trail lower bound over SubBytes, ShiftRows and the MixColumns branch number; not a probability trail.",
        },
        {
            "cipher": "aes",
            "method": "linear",
            "engine": "cpsat-active",
            "objective": "active",
            "status": "implemented",
            "description": "AES linear active-byte wide-trail lower bound; not a full 8-bit LAT characteristic.",
        },
        {
            "cipher": "aes",
            "method": "integral",
            "engine": "square-integral",
            "objective": "key-recovery",
            "status": "implemented",
            "description": "Runnable 4-round AES-128 Square/integral attack: 3 full rounds (1 active byte, 256 texts per set) are balanced; guess the last-round key bytes, then invert the AES-128 key schedule. Clearly bounded to 4 of 10 rounds.",
        },
        {
            "cipher": "aes",
            "method": "integral",
            "engine": "square-distinguisher",
            "objective": "balanced",
            "status": "implemented",
            "description": "Classic 3-full-round AES-128 integral distinguisher: 1 active input byte, all 16 output bytes XOR to zero over the 256-text set.",
        },
        {
            "cipher": "aes",
            "method": "key-recovery",
            "engine": "square-integral",
            "objective": "key-recovery",
            "status": "implemented",
            "description": "Key-recovery view of the 4-round AES-128 Square integral attack (recovers last-round key bytes and master key; bounded to 4 of 10 rounds).",
        },
    ]


def run_search(cipher: str, method: str, rounds: int, objective: str = "weight",
               timeout: float = 60.0, **kwargs: Any) -> Dict[str, Any]:
    cipher = cipher.lower()
    method = method.lower()
    engine = str(kwargs.pop("engine", "auto")).lower()
    if method == "sample":
        from . import empirical

        def _int(value):
            if value in (None, ""):
                return 1
            return int(value, 16) if isinstance(value, str) else int(value)

        target = kwargs.pop("target", None)
        if isinstance(target, str):
            target = bytes.fromhex(target)
        return empirical.sample(
            cipher,
            variant=kwargs.pop("variant", None),
            input_diff=_int(kwargs.pop("input_diff", 1)),
            samples=int(kwargs.pop("samples", 200)),
            target=target,
            seed=int(kwargs.pop("seed", 0)),
        ).as_dict()

    if method == "linear" and cipher in {"ascon", "photon", "xoodoo", "sha3"}:
        from . import ascon_trail, photon_trail, sha3_trail, xoodoo_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        workers = int(kwargs.pop("workers", 8))
        input_mask = _mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None)))
        output_mask = _mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None)))
        if cipher == "ascon":
            mod = ascon_trail
        elif cipher == "photon":
            mod = photon_trail
        elif cipher == "xoodoo":
            mod = xoodoo_trail
        else:
            mod = sha3_trail
        result = mod.search_linear(
            rounds or 1, objective=objective, timeout=timeout,
            workers=workers, verbose=int(kwargs.pop("verbose", 0)),
            input_mask=input_mask, output_mask=output_mask,
        )
        data = mod.as_dict(result)
        data["method"] = "linear"
        return data

    if method == "linear" and engine in ("bit-expr", "bit-expression", "circuit") and cipher in {
        "simon", "speck", "lea", "sparx", "tea", "xtea", "chacha20", "salsa20", "cham", "gimli",
    }:
        from . import bit_expr

        workers = int(kwargs.pop("workers", 8))
        defaults = {
            "simon": 6, "speck": 6, "lea": 6, "sparx": 3,
            "tea": 2, "xtea": 2, "chacha20": 1, "salsa20": 1, "cham": 2, "gimli": 1,
        }
        kwargs.pop("verbose", None)
        return bit_expr.search_linear(
            cipher, rounds or defaults[cipher], timeout=timeout, workers=workers, **kwargs,
        )

    if method == "linear" and cipher in {"tea", "xtea", "chacha20", "salsa20", "gimli"}:
        if engine not in ("auto", "bit-expr", "bit-expression", "circuit", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported {cipher} linear engine: {engine}")
        from . import bit_expr

        workers = int(kwargs.pop("workers", 8))
        defaults = {"tea": 2, "xtea": 2, "chacha20": 1, "salsa20": 1, "gimli": 1}
        kwargs.pop("verbose", None)
        return bit_expr.search_linear(
            cipher, rounds or defaults[cipher], timeout=timeout, workers=workers, **kwargs,
        )

    if method == "linear" and cipher in {"alzette", "cham", "speck"}:
        from . import arx_linear

        workers = int(kwargs.pop("workers", 8))
        if cipher == "alzette":
            result = arx_linear.alzette_search(
                rounds=rounds or 4, timeout=timeout, workers=workers,
            )
        elif cipher == "cham":
            result = arx_linear.cham_search(
                rounds=rounds or 12, timeout=timeout, workers=workers,
            )
        else:
            result = arx_linear.speck_search(
                rounds=rounds or 6, word_bits=int(kwargs.pop("word_bits", 32)),
                timeout=timeout, workers=workers,
            )
        data = result.as_dict()
        data["method"] = "linear"
        return data

    if method == "linear" and cipher in {"simon", "lea", "sparx"}:
        if engine not in ("auto", "cpsat", "cp-sat", "ortools", "cpsat-linear", "cpsat-arx-linear"):
            raise NotImplementedError(f"unsupported {cipher} linear engine: {engine}")
        from . import simon_linear

        workers = int(kwargs.pop("workers", 8))
        if cipher == "simon":
            result = simon_linear.simon_search(
                rounds=rounds or 6,
                word_bits=int(kwargs.pop("word_bits", 16)),
                timeout=timeout, workers=workers,
            )
        elif cipher == "lea":
            from . import arx_linear

            result = arx_linear.lea_search(
                rounds=rounds or 6, timeout=timeout, workers=workers,
            )
        else:
            from . import arx_linear

            result = arx_linear.sparx_search(
                rounds=rounds or 3,
                words=int(kwargs.pop("words", 4)),
                timeout=timeout, workers=workers,
            )
        data = result.as_dict()
        data["method"] = "linear"
        return data

    if method == "linear" and cipher == "sm4":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools", "cpsat-linear"):
            raise NotImplementedError(f"unsupported sm4 linear engine: {engine}")
        from . import sm4_linear

        workers = int(kwargs.pop("workers", 8))
        result = sm4_linear.sm4_search(
            rounds=rounds or 4, timeout=timeout, workers=workers,
        )
        data = result.as_dict()
        data["method"] = "linear"
        return data

    if method == "hash-differential":
        from . import hash_diff

        if cipher not in ("md5", "sha1", "sha256", "sha512", "sm3"):
            raise NotImplementedError(f"no hash-differential model for {cipher}")
        block_len = 128 if cipher == "sha512" else 64
        message = bytes(block_len)
        diff = bytes([1]) + bytes(block_len - 1)
        data = hash_diff.sample_hash_differential(
            cipher, message, diff,
            samples=int(kwargs.pop("samples", 100)),
            seed=int(kwargs.pop("seed", 0)),
        ).as_dict()
        data["cipher"] = cipher
        data["method"] = "hash-differential"
        data["status"] = "empirical"
        return data

    if method == "message-modification":
        from . import hash_diff

        if cipher not in ("md5", "sha1", "sha256", "sha512", "sm3"):
            raise NotImplementedError(f"no message-modification model for {cipher}")
        block_len = 128 if cipher == "sha512" else 64
        block = bytes(range(block_len))
        step = int(kwargs.pop("step", 0))
        target = kwargs.pop("target", 0x12345678)
        if isinstance(target, str):
            target = int(target, 16)
        target = int(target)
        if cipher == "md5":
            res = hash_diff.modify_md5_word(block, step, target)
        elif cipher == "sha1":
            res = hash_diff.modify_sha1_word(block, step, target)
        elif cipher == "sha256":
            res = hash_diff.modify_sha256_word(block, step, target)
        elif cipher == "sha512":
            res = hash_diff.modify_sha512_word(block, step, target)
        else:
            res = hash_diff.modify_sm3_word(block, step, target)
        ok = bool(res.get("ok"))
        return {
            "cipher": cipher,
            "algorithm": cipher,
            "method": "message-modification",
            "kind": "single-step-message-modification",
            "status": "optimal" if ok else "infeasible",
            "rounds": 1,
            "verified": ok,
            "verification": {"ok": ok, "step": step, "target": target},
            "trail": [{"round": 1, "step": step, "result": res}],
            "probability_log2": None,
            "input_diff": block.hex(),
            "output_diff": str(res.get("word_value", res.get("block_hex", ""))),
            "model_boundary": "single compression-function step; not a full collision attack",
            "message": "single-step message-word modification verified by direct trace",
        }

    if method == "differential" and cipher in {
        "tea", "xtea", "hight", "clefia", "camellia", "belt", "gimli",
        "sha3", "zuc", "chacha20", "salsa20", "grain-128", "grain-128aead",
        "trivium",
    }:
        def _diff(value, default):
            if value in (None, ""):
                return default
            return int(value, 16) if isinstance(value, str) else int(value)

        workers = int(kwargs.pop("workers", 8))
        if cipher in ("tea", "xtea"):
            from . import arx_trails

            fn = arx_trails.tea_search if cipher == "tea" else arx_trails.xtea_search
            data = fn(
                cycles=rounds or 1,
                input_diff=_diff(kwargs.pop("input_diff", 1), 1),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher == "hight":
            from . import arx_trails

            data = arx_trails.hight_search(
                rounds=rounds or 1,
                input_diff=_diff(kwargs.pop("input_diff", 1), 1),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher == "clefia":
            from . import clefia_trail

            data = clefia_trail.search(
                rounds=rounds or 1,
                input_diff=_diff(kwargs.pop("input_diff", 1), 1),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher == "camellia":
            from . import camellia_trail

            data = camellia_trail.search(
                rounds=rounds or 1,
                input_diff=_diff(kwargs.pop("input_diff", 1 << 64), 1 << 64),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher == "belt":
            from . import belt_trail

            data = belt_trail.search(
                rounds=rounds or 1,
                input_diff=_diff(kwargs.pop("input_diff", 1), 1),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher == "gimli":
            from . import gimli_trail

            data = gimli_trail.search(
                rounds=rounds or 1,
                input_diff=_diff(kwargs.pop("input_diff", 1), 1),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher == "sha3":
            from . import sha3_trail

            result = sha3_trail.search(
                rounds=rounds or 1, objective=objective, timeout=timeout,
                workers=workers,
                input_diff=_diff(kwargs.pop("input_diff", None), None),
            )
            data = sha3_trail.as_dict(result)
        elif cipher == "zuc":
            from . import zuc_trail

            data = zuc_trail.search(
                input_diff=_diff(kwargs.pop("input_diff", 1), 1),
                timeout=timeout, workers=workers,
            ).as_dict()
        elif cipher in ("chacha20", "salsa20"):
            from . import stream_qr

            data = stream_qr.search(
                cipher,
                beam_width=int(kwargs.pop("beam_width", 20)),
                candidates=int(kwargs.pop("candidates", 6)),
                seed=int(kwargs.pop("seed", 0)),
            ).as_dict()
        elif cipher in ("grain-128", "grain-128aead"):
            from . import boolean_trails

            data = boolean_trails.grain_search(
                rounds=rounds or 16,
                input_diff=_diff(kwargs.pop("input_diff", None), None),
                timeout=timeout, workers=workers, cipher_name=cipher,
            ).as_dict()
        else:  # trivium
            from . import boolean_trails

            data = boolean_trails.trivium_search(
                rounds=rounds or 70,
                input_diff=_diff(kwargs.pop("input_diff", None), None),
                timeout=timeout, workers=workers,
            ).as_dict()
        data["method"] = "differential"
        return data

    if cipher in ("rectangle", "skinny", "led", "midori") and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported {cipher} engine: {engine}")
        from . import spn_ciphers

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = spn_ciphers.search(
            cipher,
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return result.as_dict()
    if cipher in ("rectangle", "skinny", "led", "midori") and method == "linear":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported {cipher} linear engine: {engine}")
        from . import spn_ciphers

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = spn_ciphers.search_linear(
            cipher,
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_mask=_mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None))),
            output_mask=_mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None))),
        )
        return result.as_dict()
    if cipher == "twine" and method in ("differential", "linear"):
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported TWINE engine: {engine}")
        from . import twine_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        if method == "linear":
            result = twine_trail.search_linear(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_mask=_mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None))),
                output_mask=_mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None))),
            )
        else:
            result = twine_trail.search(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_diff=_mask(kwargs.pop("input_diff", None)),
                output_diff=_mask(kwargs.pop("output_diff", None)),
            )
        return result.as_dict()
    if cipher == "alzette" and method == "differential":
        if engine not in ("auto", "arx-dp-beam", "beam"):
            raise NotImplementedError(f"unsupported Alzette engine: {engine}")
        from . import alzette_trail

        return alzette_trail.search(
            rounds,
            beam_width=int(kwargs.pop("beam_width", 20)),
            candidates=int(kwargs.pop("candidates", 8)),
            seed=int(kwargs.pop("seed", 0)),
        ).as_dict()
    if cipher == "xoodoo" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported Xoodoo engine: {engine}")
        from . import xoodoo_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = xoodoo_trail.search(
            rounds, objective=objective, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return xoodoo_trail.as_dict(result)
    if cipher == "photon" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported PHOTON engine: {engine}")
        from . import photon_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = photon_trail.search(
            rounds, objective=objective, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return photon_trail.as_dict(result)
    if cipher == "prince" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported PRINCE engine: {engine}")
        from . import prince_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = prince_trail.search(
            rounds, mode=str(kwargs.pop("mode", "auto")),
            objective=objective, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return result.as_dict()
    if cipher == "ascon" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported Ascon engine: {engine}")
        from . import ascon_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = ascon_trail.search(
            rounds, objective=objective, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return ascon_trail.as_dict(result)
    if cipher == "des" and method == "differential":
        if engine not in ("auto", "ddt-beam", "beam"):
            raise NotImplementedError(f"unsupported DES engine: {engine}")
        from . import des_trail

        return des_trail.search(
            rounds,
            beam_width=int(kwargs.pop("beam_width", 20)),
            candidates=int(kwargs.pop("candidates", 12)),
            seed=int(kwargs.pop("seed", 0)),
        ).as_dict()
    if cipher == "craft" and method == "differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported CRAFT engine: {engine}")
        from . import craft_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = craft_trail.search(
            rounds,
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
        )
        return craft_trail.as_dict(result)
    if cipher == "piccolo" and method == "differential":
        if engine not in ("auto", "ddt-beam", "beam"):
            raise NotImplementedError(f"unsupported Piccolo engine: {engine}")
        from . import piccolo_trail

        result = piccolo_trail.search(
            rounds,
            beam_width=int(kwargs.pop("beam_width", 12)),
            candidates=int(kwargs.pop("candidates", 4)),
            seed=int(kwargs.pop("seed", 0)),
        )
        return result.as_dict()
    if cipher == "warp" and method in ("differential", "linear"):
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported WARP engine: {engine}")
        from . import warp_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        if method == "linear":
            result = warp_trail.search_linear(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_mask=_mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None))),
                output_mask=_mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None))),
            )
        else:
            result = warp_trail.search(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_diff=_mask(kwargs.pop("input_diff", None)),
                output_diff=_mask(kwargs.pop("output_diff", None)),
            )
        return result.as_dict()
    if cipher == "lblock" and method in ("differential", "linear"):
        if engine not in ("auto", "cpsat", "cp-sat", "ortools"):
            raise NotImplementedError(f"unsupported LBlock engine: {engine}")
        from . import lblock_trail

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        if method == "linear":
            result = lblock_trail.search_linear(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_mask=_mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None))),
                output_mask=_mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None))),
            )
        else:
            result = lblock_trail.search(
                rounds,
                objective=objective,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 8)),
                verbose=int(kwargs.pop("verbose", 0)),
                input_diff=_mask(kwargs.pop("input_diff", None)),
                output_diff=_mask(kwargs.pop("output_diff", None)),
            )
        return result.as_dict()
    if cipher in ("lea", "cham", "sparx") and method == "differential":
        if engine not in ("auto", "arx-dp-beam", "beam"):
            raise NotImplementedError(f"unsupported {cipher} ARX engine: {engine}")
        from . import arx_ciphers

        if cipher == "lea":
            result = arx_ciphers.search_lea(
                rounds,
                beam_width=int(kwargs.pop("beam_width", 16)),
                candidates=int(kwargs.pop("candidates", 5)),
                seed=int(kwargs.pop("seed", 0)),
            )
        elif cipher == "cham":
            result = arx_ciphers.search_cham(
                rounds,
                bits=int(kwargs.pop("bits", 32)),
                beam_width=int(kwargs.pop("beam_width", 16)),
                candidates=int(kwargs.pop("candidates", 6)),
                seed=int(kwargs.pop("seed", 0)),
            )
        else:
            variant = str(kwargs.pop("variant", "SPARX-64/128"))
            words = 8 if "128" in variant.split("/")[0] else 4
            result = arx_ciphers.search_sparx(
                rounds,
                words=words,
                beam_width=int(kwargs.pop("beam_width", 12)),
                candidates=int(kwargs.pop("candidates", 4)),
                seed=int(kwargs.pop("seed", 0)),
            )
        return result.as_dict()
    if cipher == "aes" and method in ("integral", "key-recovery"):
        from . import aes_integral

        def _hex_or_none(value):
            if value in (None, ""):
                return None
            return value

        key_value = kwargs.pop("key", None) or _hex_or_none(kwargs.pop("key_hex", None))
        variant = kwargs.pop("variant", None)
        key_hex_value = key_value.decode() if isinstance(key_value, bytes) else key_value

        def _require_aes128():
            if variant is not None and str(variant).upper().replace("_", "-") not in (
                "AES-128", "AES128",
            ):
                raise NotImplementedError(
                    "AES Square key recovery currently supports AES-128 only "
                    "(key-schedule inversion from the 4-round last-round key); "
                    "use AES-192/256 only for the integral distinguisher"
                )

        if method == "key-recovery" or engine in ("square", "square-integral", "square-key-recovery"):
            if engine not in ("auto", "square", "square-integral", "square-key-recovery"):
                raise NotImplementedError(f"unsupported AES key-recovery engine: {engine}")
            _require_aes128()
            return aes_integral.square_attack(
                rounds,
                sets=int(kwargs.pop("sets", 3)),
                active_byte=int(kwargs.pop("active_byte", 0)),
                key=key_value,
                seed=int(kwargs.pop("seed", 0)),
                max_combinations=int(kwargs.pop("max_combinations", 512)),
                method=method,
            )
        if engine in ("distinguisher", "square-distinguisher", "integral-distinguisher"):
            return aes_integral.distinguish(
                rounds,
                trials=int(kwargs.pop("trials", 3)),
                active_byte=int(kwargs.pop("active_byte", 0)),
                seed=int(kwargs.pop("seed", 0)),
                key_hex=key_hex_value,
                full_rounds=bool(kwargs.pop("full_rounds", True)),
                variant=variant,
            )
        if engine in ("auto", "square-integral"):
            # Auto: 4 rounds means the runnable Square key-recovery attack;
            # other round counts select the empirical/exact distinguisher view.
            if rounds == 4 and (variant is None or str(variant).upper().replace("_", "-") in (
                "AES-128", "AES128",
            )):
                return aes_integral.square_attack(
                    rounds,
                    sets=int(kwargs.pop("sets", 3)),
                    active_byte=int(kwargs.pop("active_byte", 0)),
                    key=key_value,
                    seed=int(kwargs.pop("seed", 0)),
                    max_combinations=int(kwargs.pop("max_combinations", 512)),
                    method=method,
                )
            return aes_integral.distinguish(
                rounds,
                trials=int(kwargs.pop("trials", 3)),
                active_byte=int(kwargs.pop("active_byte", 0)),
                seed=int(kwargs.pop("seed", 0)),
                key_hex=key_hex_value,
                full_rounds=bool(kwargs.pop("full_rounds", True)),
                variant=variant,
            )
        raise NotImplementedError(f"unsupported AES integral engine: {engine}")
    if cipher == "aes" and method in ("differential", "linear"):
        if engine not in ("auto", "cpsat", "cp-sat", "ortools", "active", "cpsat-active"):
            raise NotImplementedError(f"unsupported AES active model engine: {engine}")
        from . import aes_active

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        result = aes_active.search(
            rounds,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            verbose=int(kwargs.pop("verbose", 0)),
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
            method=method,
        )
        return result.as_dict()
    if cipher in ("present", "gift", "rectangle") and method == "differential-linear":
        if engine not in ("auto", "spn-beam", "beam"):
            raise NotImplementedError(f"unsupported differential-linear engine: {engine}")
        from . import differential_linear

        diff_rounds = int(kwargs.pop("differential_rounds", max(1, rounds // 2)))
        lin_rounds = int(kwargs.pop("linear_rounds", max(1, rounds - diff_rounds)))
        return differential_linear.plan_for(
            cipher, diff_rounds, lin_rounds, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)), objective=objective,
        ).as_dict()
    if cipher in ("present", "gift", "rectangle") and method == "boomerang":
        if engine not in ("auto", "spn-beam", "beam"):
            raise NotImplementedError(f"unsupported boomerang engine: {engine}")
        from . import boomerang

        upper = int(kwargs.pop("upper_rounds", max(1, rounds // 2)))
        lower = int(kwargs.pop("lower_rounds", max(1, rounds - upper)))
        return boomerang.plan_for(
            cipher, upper, lower, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)), objective=objective,
        ).as_dict()
    if cipher in ("present", "gift", "rectangle") and method == "key-recovery":
        if engine not in ("auto", "planner"):
            raise NotImplementedError(f"unsupported key-recovery engine: {engine}")
        from . import key_recovery

        key_bits = int(kwargs.pop("key_bits", 80 if cipher == "present" else 128))
        return key_recovery.plan_from_search(
            cipher, rounds,
            key_bits=key_bits,
            recovery_rounds=int(kwargs.pop("recovery_rounds", 1)),
            objective=objective,
            timeout=timeout,
            workers=int(kwargs.pop("workers", 8)),
            target_pairs=int(kwargs.pop("target_pairs", 2)),
        ).as_dict()
    if cipher in ("present", "gift", "rectangle", "skinny", "led", "midori") and method == "impossible-differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools", "cpsat-proof", "mitm", "auto-mitm"):
            raise NotImplementedError(f"unsupported impossible-differential engine: {engine}")
        from . import impossible

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        input_diff = _mask(kwargs.pop("input_diff", None))
        output_diff = _mask(kwargs.pop("output_diff", None))
        if input_diff is None or output_diff is None:
            return impossible.auto_search(
                cipher,
                rounds,
                timeout=float(timeout),
                workers=int(kwargs.pop("workers", 4)),
                include_nibbles=bool(kwargs.pop("include_nibbles", True)),
                verify=bool(kwargs.pop("verify", True)),
                max_candidates=kwargs.pop("max_candidates", None),
            )
        return impossible.check_for(
            cipher, rounds, input_diff, output_diff,
            timeout=timeout, workers=int(kwargs.pop("workers", 4)),
        ).as_dict()
    if method == "linear-hull" and cipher in ("present", "gift") and engine in (
        "auto", "trail-graph", "graph", "cryptagraph",
    ):
        from . import trail_graph

        workers = int(kwargs.pop("workers", 8))
        return trail_graph.analyze(
            cipher, rounds,
            max_trails=int(kwargs.pop("max_trails", 8)),
            timeout=timeout, workers=workers,
            same_weight=bool(kwargs.pop("same_weight", False)),
        )
    if cipher in ("present", "gift", "rectangle") and method == "integral":
        if engine in ("division", "division-property", "auto"):
            from . import division, integral_eval

            active = kwargs.pop("active_bits", list(range(16)))
            if isinstance(active, str):
                active = integral_eval.parse_bits(active)
            bits = kwargs.pop("bits", None)
            if isinstance(bits, str):
                bits = integral_eval.parse_bits(bits)
            return division.search_for(
                cipher, rounds, active,
                timeout=timeout,
                workers=int(kwargs.pop("workers", 4)),
                bits=bits,
            ).as_dict()
        if engine == "empirical" and cipher in ("present", "gift"):
            from . import integral_eval

            active = kwargs.pop("active_bits", list(range(16)))
            if isinstance(active, str):
                active = integral_eval.parse_bits(active)
            return integral_eval.evaluate(
                cipher,
                rounds,
                active,
                keys=int(kwargs.pop("keys", 2)),
                bases=int(kwargs.pop("bases", 1)),
                seed=int(kwargs.pop("seed", 0)),
                max_active_bits=int(kwargs.pop("max_active_bits", 16)),
                timeout=timeout,
            ).as_dict()
        raise NotImplementedError(f"unsupported integral engine: {engine}")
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
    if method in {
        "linear", "integral", "impossible-differential", "boomerang",
        "rectangle", "differential-linear", "key-recovery", "hash-differential",
    }:
        from . import method_plans

        return method_plans.plan(cipher, method, rounds=rounds, **kwargs)
    raise NotImplementedError(
        f"search '{method}' for '{cipher}' is not implemented yet; "
        f"see `symagent methods` for the current matrix"
    )
