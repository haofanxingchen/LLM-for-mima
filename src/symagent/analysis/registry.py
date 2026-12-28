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
        *[
            entry
            for c_slug, c_name in (
                ("skinny", "SKINNY-64"),
                ("led", "LED"),
                ("midori", "MIDORI-64"),
                ("prince", "PRINCE"),
                ("mantis", "MANTIS"),
                ("qarma64", "QARMA-64"),
                ("craft", "CRAFT"),
                ("noekeon", "NOEKEON"),
                ("serpent", "Serpent-S0"),
                ("gift-cofb", "GIFTb-128 (GIFT-COFB)"),
                ("photon", "PHOTON-144"),
                ("spongent", "Spongent-pi[88]"),
                ("klein", "KLEIN-64"),
                ("princev2", "PRINCEv2"),
                ("qarmav2", "QARMAv2-64"),
            )
            for entry in (
                {
                    "cipher": c_slug,
                    "method": "integral",
                    "engine": "division-property",
                    "objective": "balanced",
                    "status": "implemented",
                    "description": f"Bit-based division-property search over {c_name}'s 4-bit S-box and GF(2) linear layer (COPY+XOR).",
                },
                {
                    "cipher": c_slug,
                    "method": "impossible-differential",
                    "engine": "cpsat-proof",
                    "objective": "feasibility",
                    "status": "implemented",
                    "description": f"Prove a fixed {c_name} input/output differential impossible via DDT/linear-layer CP-SAT infeasibility.",
                },
                {
                    "cipher": c_slug,
                    "method": "zero-correlation-linear",
                    "engine": "cpsat-proof",
                    "objective": "feasibility",
                    "status": "implemented",
                    "description": f"Prove a fixed {c_name} input/output linear mask pair has strictly zero correlation via LAT/L^T CP-SAT infeasibility.",
                },
                {
                    "cipher": c_slug,
                    "method": "boomerang",
                    "engine": "spn-beam",
                    "objective": "probability",
                    "status": "implemented-heuristic",
                    "description": f"Boomerang / joint 1-round BCT sandwich estimate for {c_name} with independent BCT verification.",
                },
                {
                    "cipher": c_slug,
                    "method": "differential-linear",
                    "engine": "spn-beam",
                    "objective": "correlation",
                    "status": "implemented-heuristic",
                    "description": f"Differential-linear / joint 1-round DLCT estimate for {c_name} with independent DLCT verification.",
                },
                {
                    "cipher": c_slug,
                    "method": "key-recovery",
                    "engine": "planner",
                    "objective": "cost",
                    "status": "implemented-planner",
                    "description": f"Conservative key-recovery cost plan from a {c_name} differential trail.",
                },
                {
                    "cipher": c_slug,
                    "method": "differential-hull",
                    "engine": "cpsat",
                    "objective": "hull-lower-bound",
                    "status": "implemented",
                    "description": f"Multi-trail CP-SAT differential hull clustering lower bound for {c_name} with independent verification.",
                },
                {
                    "cipher": c_slug,
                    "method": "linear-hull",
                    "engine": "cpsat",
                    "objective": "hull-lower-bound",
                    "status": "implemented",
                    "description": f"Multi-trail CP-SAT linear hull squared-correlation potential for {c_name} with independent verification.",
                },
            )
        ],
        *[
            entry
            for c_slug, c_name in (
                ("mantis", "MANTIS"),
                ("noekeon", "NOEKEON"),
                ("gift-cofb", "GIFTb-128 (GIFT-COFB)"),
                ("spongent", "Spongent-pi[88]"),
            )
            for entry in (
                {
                    "cipher": c_slug,
                    "method": "differential",
                    "engine": "cpsat",
                    "objective": "weight|active",
                    "status": "implemented",
                    "description": f"{c_name} differential characteristic search over its 4-bit S-box DDT and GF(2) linear layer via generic SPN CP-SAT.",
                },
                {
                    "cipher": c_slug,
                    "method": "linear",
                    "engine": "cpsat",
                    "objective": "weight|active",
                    "status": "implemented",
                    "description": f"{c_name} linear characteristic search over its 4-bit S-box LAT and GF(2) linear layer via generic SPN CP-SAT.",
                },
            )
        ],
        *[
            {
                "cipher": c_slug,
                "method": "linear",
                "engine": "cpsat",
                "objective": "weight|active",
                "status": "implemented",
                "description": f"{c_name} linear characteristic search over its 4-bit S-box LAT and GF(2) linear layer via generic SPN CP-SAT.",
            }
            for c_slug, c_name in (
                ("qarma64", "QARMA-64"),
                ("craft", "CRAFT"),
                ("serpent", "Serpent-S0"),
            )
        ],
        {
            "cipher": "prince",
            "method": "differential",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "PRINCE differential characteristic search over its 4-bit S-box DDT and M-layer via generic SPN CP-SAT.",
        },
        {
            "cipher": "prince",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight|active",
            "status": "implemented",
            "description": "PRINCE linear characteristic search over its 4-bit S-box LAT and M-layer via generic SPN CP-SAT.",
        },
        {
            "cipher": "sm4",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight",
            "status": "implemented",
            "description": "SM4 linear characteristic search via exact 8-bit LAT + linear layer CP-SAT with independent correlation verification.",
        },
        {
            "cipher": "simon",
            "method": "linear",
            "engine": "cpsat",
            "objective": "weight",
            "status": "implemented",
            "description": "SIMON active-AND linear characteristic search via CP-SAT with independent mask verification.",
        },
        {
            "cipher": "aes",
            "method": "integral",
            "engine": "division-property",
            "objective": "balanced",
            "status": "implemented",
            "description": "AES-128 word-based division property CP-SAT formal integral barrier proof (3r/4r balanced, 5r witness).",
        },
        *[
            {
                "cipher": c_slug,
                "method": "differential",
                "engine": "cpsat",
                "objective": "weight",
                "status": "implemented",
                "description": f"{c_name} differential characteristic search via BitTrail/CP-SAT with independent verification.",
            }
            for c_slug, c_name in (
                ("camellia", "Camellia"),
                ("clefia", "CLEFIA"),
                ("belt", "Bel-T"),
                ("gimli", "Gimli"),
                ("xoodoo", "Xoodoo"),
                ("photon", "PHOTON"),
                ("sha3", "SHA-3/Keccak"),
                ("zuc", "ZUC"),
                ("tea", "TEA"),
                ("xtea", "XTEA"),
                ("hight", "HIGHT"),
            )
        ],
        *[
            {
                "cipher": c_slug,
                "method": "linear",
                "engine": "cpsat",
                "objective": "weight",
                "status": "implemented",
                "description": f"{c_name} linear characteristic search via CP-SAT with independent verification.",
            }
            for c_slug, c_name in (
                ("xoodoo", "Xoodoo"),
                ("photon", "PHOTON"),
                ("sha3", "SHA-3/Keccak"),
            )
        ],
        *[
            {
                "cipher": c_slug,
                "method": "differential",
                "engine": "arx-dp-beam",
                "objective": "weight",
                "status": "implemented-heuristic",
                "description": f"{c_name} ARX differential beam search with exact carry-DP modular-addition verification.",
            }
            for c_slug, c_name in (
                ("alzette", "Alzette"),
                ("chacha20", "ChaCha20 QR"),
                ("salsa20", "Salsa20 QR"),
            )
        ],
        *[
            {
                "cipher": c_slug,
                "method": "cube",
                "engine": "cube-blr",
                "objective": "superpoly",
                "status": "implemented",
                "description": f"{c_name} reduced-round Cube attack & BLR superpoly linearity tester with fresh-key verification.",
            }
            for c_slug, c_name in (
                ("trivium", "Trivium"),
                ("grain-128", "Grain-128"),
                ("grain-128aead", "Grain-128AEAD"),
            )
        ],
        *[
            entry
            for c_slug, c_name in (("sha256", "SHA-256"), ("sha512", "SHA-512"))
            for entry in (
                {
                    "cipher": c_slug,
                    "method": "hash-differential",
                    "engine": "compression-trace",
                    "objective": "diff",
                    "status": "implemented",
                    "description": f"{c_name} pure-Python compression trace (hashlib-verified) & step-reduced differential probe.",
                },
                {
                    "cipher": c_slug,
                    "method": "message-modification",
                    "engine": "step-solver",
                    "objective": "target-state",
                    "status": "implemented",
                    "description": f"{c_name} exact single-step message modification (steps 0..15) with independent trace verification.",
                },
            )
        ],
        *[
            {
                "cipher": c_slug,
                "method": "zero-correlation-linear",
                "engine": "cpsat-proof",
                "objective": "feasibility",
                "status": "implemented",
                "description": f"Prove a fixed {c_slug.upper()} input/output linear mask pair has strictly zero correlation via LAT/L^T CP-SAT infeasibility.",
            }
            for c_slug in ("present", "gift", "rectangle", "skinny", "led", "midori", "prince")
        ],
        {
            "cipher": "speck",
            "method": "rotational-xor",
            "engine": "rx-automaton",
            "objective": "probability",
            "status": "implemented",
            "description": "SPECK32/64 Rotational-XOR (RX) exact carry-automaton probability & fresh-key distinguisher.",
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
            "cipher": "blake3",
            "method": "hash-differential",
            "engine": "arx-compression",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "Round-reduced BLAKE3 7-round ARX compression differential propagation & official KAT alignment check.",
        },
        {
            "cipher": "siphash",
            "method": "differential",
            "engine": "arx-sipround",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "Round-reduced SipHash ARX SipRound differential propagation & official test.c KAT alignment check.",
        },
        {
            "cipher": "deoxys-bc",
            "method": "differential",
            "engine": "cpsat-tweakey",
            "objective": "active",
            "status": "implemented",
            "description": "Exact CP-SAT byte-level single-key and Related-Tweakey (STK h-permutation + cancellation) active S-box search for Deoxys-BC-256/384.",
        },
        {
            "cipher": "poseidon2",
            "method": "algebraic-cico",
            "engine": "fp-interpolation",
            "objective": "cico",
            "status": "implemented",
            "description": "Poseidon2 Goldilocks matrix/bijection audit and small prime-field univariate CICO polynomial interpolation & root recovery.",
        },
        {
            "cipher": "speck",
            "method": "linear",
            "engine": "dag-cpsat",
            "objective": "weight",
            "status": "implemented",
            "description": "CLAASP-style CipherDAG CP-SAT exact linear characteristic search for SPECK32/64 using Wallen/Schulte-Geers MOD_ADD automaton.",
        },
        {
            "cipher": "alzette",
            "method": "linear",
            "engine": "dag-cpsat",
            "objective": "weight",
            "status": "implemented",
            "description": "CLAASP-style CipherDAG CP-SAT exact linear characteristic search for 64-bit Alzette ARX-box.",
        },
        {
            "cipher": "poly1305",
            "method": "algebraic-forgery",
            "engine": "fp-algebra",
            "objective": "forgery",
            "status": "implemented",
            "description": "RFC 8439 Poly1305 KAT verification and exact F_{2^130-5} algebraic key recovery + universal forgery under one-time key reuse.",
        },
        {
            "cipher": "qarma64",
            "method": "differential",
            "engine": "reflection-audit",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "QARMA-64 sigma_0 involution sboxU audit, official r=5/6/7 KATs, and reflection differential diffusion check.",
        },
        {
            "cipher": "serpent",
            "method": "differential",
            "engine": "sboxu-audit",
            "objective": "sbox",
            "status": "implemented",
            "description": "Serpent all-8 S-box sboxU CCZ/optimal-4bit classification audit and official NESSIE KAT verification.",
        },
        {
            "cipher": "lowmc",
            "method": "integral",
            "engine": "higher-order-cube",
            "objective": "balanced",
            "status": "implemented",
            "description": "LowMC-128 3-bit APN quadratic S-box audit and exact higher-order cube zero-sum verification across all 128 output bits.",
        },
        {
            "cipher": "rc5",
            "method": "differential",
            "engine": "ddr-arx-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "RC5-32/12/16 RFC 2040 KAT verification and data-dependent rotation differential avalanche analysis.",
        },
        {
            "cipher": "noekeon",
            "method": "differential",
            "engine": "involution-sbox-audit",
            "objective": "sbox",
            "status": "implemented",
            "description": "NOEKEON NESSIE KAT verification, Gamma 4-bit involutional S-box audit, and Direct vs Indirect mode diffusion.",
        },
        {
            "cipher": "simeck",
            "method": "differential",
            "engine": "and-rx-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "Simeck32/64, Simeck48/96, Simeck64/128 CHES 2015 KATs and reduced-round AND-RX differential bias analysis.",
        },
        {
            "cipher": "kuznyechik",
            "method": "differential",
            "engine": "mds-sbox-audit",
            "objective": "branch-number",
            "status": "implemented",
            "description": "Kuznyechik RFC 7801 KAT verification, 8-bit S-box pi audit, and 16-byte MDS linear layer L branch-number verification.",
        },
        {
            "cipher": "aes-gcm",
            "method": "aead-nonce-reuse-forgery",
            "engine": "gf128-algebra",
            "objective": "forgery",
            "status": "implemented",
            "description": "NIST SP 800-38D AES-GCM KAT verification and Joux Forbidden Attack GHASH nonce-reuse universal forgery.",
        },
        {
            "cipher": "turboshake",
            "method": "hash-differential",
            "engine": "keccak12-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "IETF RFC 9861 TurboSHAKE128/256 KAT verification and reduced-round Keccak-p[1600,12] diffusion analysis.",
        },
        {
            "cipher": "blake2b",
            "method": "hash-differential",
            "engine": "arx64-compression-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "IETF RFC 7693 BLAKE2b-512 KAT verification and reduced-round 64-bit ARX compression diffusion analysis.",
        },
        {
            "cipher": "tinyjambu",
            "method": "differential",
            "engine": "nlfsr-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "NIST LWC Finalist TinyJAMBU-128 v2 AEAD verification and reduced-step 128-bit keyed NLFSR diffusion.",
        },
        {
            "cipher": "sparkle",
            "method": "hash-differential",
            "engine": "alzette-sponge-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "NIST LWC Finalist Sparkle384/Esch256 KAT verification and reduced-step Alzette sponge diffusion.",
        },
        {
            "cipher": "anemoi",
            "method": "algebraic",
            "engine": "flystel-ao-audit",
            "objective": "algebraic",
            "status": "implemented",
            "description": "CRYPTO 2023 Anemoi-Goldilocks-t4 Open Flystel bijection, MDS invertibility, and prime-field diffusion audit.",
        },
        {
            "cipher": "aes-gcm-siv",
            "method": "aead-misuse-resistance",
            "engine": "polyval-siv",
            "objective": "misuse-resistance",
            "status": "implemented",
            "description": "IETF RFC 8452 AES-GCM-SIV KAT verification and nonce-reuse synthetic-IV independence check.",
        },
        {
            "cipher": "xchacha20",
            "method": "stream-differential",
            "engine": "hchacha20-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "IETF CFRG XChaCha20/HChaCha20 KAT verification and 192-bit nonce subkey avalanche.",
        },
        {
            "cipher": "kangarootwelve",
            "method": "hash-differential",
            "engine": "keccak12-tree",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "IETF RFC 9861 KangarooTwelve KT128/KT256 KATs and 8 KiB chunked tree-hashing verification.",
        },
        {
            "cipher": "xoodyak",
            "method": "hash-differential",
            "engine": "cyclist-sponge",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "NIST LWC Finalist Xoodyak-Hash KAT and Xoodyak-AEAD Cyclist sponge verification.",
        },
        {
            "cipher": "rc6",
            "method": "differential",
            "engine": "quad-ddr-diff",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "AES Finalist RC6-32/20/16 KAT verification and quadratic data-dependent rotation avalanche.",
        },
        {
            "cipher": "magma",
            "method": "differential",
            "engine": "gost-sbox-audit",
            "objective": "sbox",
            "status": "implemented",
            "description": "RFC 8891 Magma KAT verification and all-8 standardized 4-bit S-box DU audit.",
        },
        {
            "cipher": "twofish",
            "method": "differential",
            "engine": "key-dep-sbox-audit",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "AES Finalist Twofish-128 KAT, q0/q1 bijection audit, and reduced-round avalanche.",
        },
        {
            "cipher": "seed",
            "method": "differential",
            "engine": "feistel-avalanche",
            "objective": "empirical",
            "status": "implemented-empirical",
            "description": "RFC 4269 SEED-128 KAT verification and 16-round Feistel avalanche analysis.",
        },
        {
            "cipher": "griffin",
            "method": "algebraic",
            "engine": "horst-ao-audit",
            "objective": "algebraic",
            "status": "implemented",
            "description": "CRYPTO 2023 Griffin-Goldilocks-t4 Horst bijection and 4x4 MDS diffusion audit.",
        },
        {
            "cipher": "rescue-prime",
            "method": "algebraic",
            "engine": "marvellous-ao-audit",
            "objective": "algebraic",
            "status": "implemented",
            "description": "Rescue-Prime-Goldilocks-t4 alternating x^7/x^{1/7} bijection and 4x4 MDS diffusion audit.",
        },
    ]


def run_search(cipher: str, method: str, rounds: int, objective: str = "weight",
               timeout: float = 60.0, **kwargs: Any) -> Dict[str, Any]:
    cipher = cipher.lower()
    method = method.lower()
    engine = str(kwargs.pop("engine", "auto")).lower()
    _spn_diff_direct = ("rectangle", "skinny", "led", "midori", "prince", "mantis", "noekeon", "gift-cofb", "spongent")
    _spn_diff_opt = ("qarma64", "serpent")
    if (cipher in _spn_diff_direct or (cipher in _spn_diff_opt and engine in ("cpsat", "cp-sat", "ortools"))) and method == "differential":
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
    if cipher in ("rectangle", "skinny", "led", "midori", "prince", "mantis", "qarma64", "craft", "noekeon", "serpent", "gift-cofb", "spongent") and method == "linear":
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
    if cipher == "aes" and method == "differential":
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
        )
        return result.as_dict()
    from . import spn_ciphers as _spn_ciphers

    _spn7 = tuple(_spn_ciphers.ALL_SPN_SPECS)
    if cipher in _spn7 and method == "differential-linear":
        if engine not in ("auto", "spn-beam", "beam", "dlct"):
            raise NotImplementedError(f"unsupported differential-linear engine: {engine}")
        from . import differential_linear

        diff_rounds = int(kwargs.pop("differential_rounds", max(1, rounds // 2)))
        lin_rounds = int(kwargs.pop("linear_rounds", max(1, rounds - diff_rounds)))
        middle_rounds = int(kwargs.pop("middle_rounds", 1 if engine == "dlct" else 0))
        return differential_linear.plan_for(
            cipher, diff_rounds, lin_rounds, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)), objective=objective,
            middle_rounds=middle_rounds,
        ).as_dict()
    if cipher in _spn7 and method == "boomerang":
        if engine not in ("auto", "spn-beam", "beam", "bct"):
            raise NotImplementedError(f"unsupported boomerang engine: {engine}")
        from . import boomerang

        upper = int(kwargs.pop("upper_rounds", max(1, rounds // 2)))
        lower = int(kwargs.pop("lower_rounds", max(1, rounds - upper)))
        middle_rounds = int(kwargs.pop("middle_rounds", 1 if engine == "bct" else 0))
        return boomerang.plan_for(
            cipher, upper, lower, timeout=timeout,
            workers=int(kwargs.pop("workers", 8)), objective=objective,
            middle_rounds=middle_rounds,
        ).as_dict()
    if cipher in _spn7 and method == "key-recovery":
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
    if cipher in _spn7 and method == "impossible-differential":
        if engine not in ("auto", "cpsat", "cp-sat", "ortools", "cpsat-proof"):
            raise NotImplementedError(f"unsupported impossible-differential engine: {engine}")
        from . import impossible

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        input_diff = _mask(kwargs.pop("input_diff", None))
        output_diff = _mask(kwargs.pop("output_diff", None))
        if input_diff is None or output_diff is None:
            return impossible.search_single_bit(
                cipher,
                rounds,
                max_pairs=int(kwargs.pop("max_pairs", 64)),
                seed=int(kwargs.pop("seed", 0)),
                timeout=min(float(timeout), 5.0),
                workers=int(kwargs.pop("workers", 4)),
            )
        return impossible.check_for(
            cipher, rounds, input_diff, output_diff,
            timeout=timeout, workers=int(kwargs.pop("workers", 4)),
        ).as_dict()
    if cipher in _spn7 and method == "integral":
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
    if cipher == "sm4" and method == "linear":
        from . import sm4_linear

        return sm4_linear.sm4_search(
            rounds=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8)),
        ).as_dict()
    if cipher == "simon" and method == "linear":
        from . import simon_linear

        return simon_linear.simon_search(
            rounds=rounds, word_bits=int(kwargs.pop("word_bits", 16)),
            timeout=timeout, workers=int(kwargs.pop("workers", 8)),
        ).as_dict()
    if cipher == "aes" and method == "integral":
        from . import aes_division_property

        return aes_division_property.prove_aes128_division_property_integral_barrier(
            timeout=min(float(timeout), 30.0),
        )
    if cipher == "camellia" and method == "differential":
        from . import camellia_trail

        return camellia_trail.search(
            rounds=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8)),
        ).as_dict()
    if cipher == "clefia" and method == "differential":
        from . import clefia_trail

        return clefia_trail.search(
            rounds=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8)),
        ).as_dict()
    if cipher == "belt" and method == "differential":
        from . import belt_trail

        return belt_trail.search(
            rounds=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8)),
        ).as_dict()
    if cipher == "gimli" and method == "differential":
        from . import gimli_trail

        return gimli_trail.search(
            rounds=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8)),
        ).as_dict()
    if cipher == "xoodoo" and method in ("differential", "linear"):
        from . import xoodoo_trail

        fn = xoodoo_trail.search_linear if method == "linear" else xoodoo_trail.search
        return xoodoo_trail.as_dict(
            fn(rounds, objective=objective, timeout=timeout, workers=int(kwargs.pop("workers", 8)))
        )
    if cipher == "photon" and method in ("differential", "linear"):
        from . import photon_trail

        fn = photon_trail.search_linear if method == "linear" else photon_trail.search
        return photon_trail.as_dict(
            fn(rounds, objective=objective, timeout=timeout, workers=int(kwargs.pop("workers", 8)))
        )
    if cipher == "sha3" and method in ("differential", "linear"):
        from . import sha3_trail

        fn = sha3_trail.search_linear if method == "linear" else sha3_trail.search
        return sha3_trail.as_dict(
            fn(rounds=rounds, objective=objective, timeout=timeout, workers=int(kwargs.pop("workers", 8)))
        )
    if cipher == "zuc" and method == "differential":
        from . import zuc_trail

        return zuc_trail.search(timeout=timeout, workers=int(kwargs.pop("workers", 8))).as_dict()
    if cipher == "alzette" and method == "differential":
        from . import alzette_trail

        return alzette_trail.search(
            rounds=rounds,
            beam_width=int(kwargs.pop("beam_width", 20)),
            candidates=int(kwargs.pop("candidates", 8)),
        ).as_dict()
    if cipher in ("chacha20", "salsa20") and method == "differential":
        from . import stream_qr

        return stream_qr.search(
            cipher,
            beam_width=int(kwargs.pop("beam_width", 20)),
            candidates=int(kwargs.pop("candidates", 6)),
        ).as_dict()
    if cipher in ("tea", "xtea", "hight") and method == "differential":
        from . import arx_trails

        if cipher == "tea":
            return arx_trails.tea_search(cycles=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8))).as_dict()
        if cipher == "xtea":
            return arx_trails.xtea_search(cycles=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8))).as_dict()
        return arx_trails.hight_search(rounds=rounds, timeout=timeout, workers=int(kwargs.pop("workers", 8))).as_dict()
    if cipher in ("trivium", "grain-128", "grain-128aead") and method == "cube":
        from . import stream_cube

        return stream_cube.search_cube(
            cipher,
            rounds=rounds,
            cube_size=int(kwargs.pop("cube_size", 3)),
            max_cubes=int(kwargs.pop("max_cubes", 24)),
            blr_trials=int(kwargs.pop("blr_trials", 16)),
            verify_keys=int(kwargs.pop("verify_keys", 12)),
            seed=int(kwargs.pop("seed", 42)),
        )
    if cipher in ("sha256", "sha512") and method == "hash-differential":
        from . import sha2_diff

        return sha2_diff.sample_diff(
            algorithm=cipher,
            steps=rounds,
            word_index=int(kwargs.pop("word_index", 0)),
            word_diff=int(kwargs.pop("word_diff", 0x80000000)),
            samples=int(kwargs.pop("samples", 64)),
            seed=int(kwargs.pop("seed", 42)),
        )
    if cipher in ("sha256", "sha512") and method == "message-modification":
        from . import sha2_diff

        block_size = 64 if cipher == "sha256" else 128
        block = bytes.fromhex(str(kwargs.pop("block_hex", "00" * block_size)))
        step = int(kwargs.pop("step", min(max(0, rounds - 1), 15)))
        target_a = int(kwargs.pop("target_a", 0x12345678))
        return sha2_diff.single_step_message_modify(cipher, block, step, target_a)
    if cipher in _spn7 and method == "differential-hull":
        from . import spn_hull

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        return spn_hull.estimate_diff_hull(
            cipher,
            rounds,
            input_diff=_mask(kwargs.pop("input_diff", None)),
            output_diff=_mask(kwargs.pop("output_diff", None)),
            max_trails=int(kwargs.pop("max_trails", 12)),
            timeout=timeout,
            workers=int(kwargs.pop("workers", 4)),
            same_weight=bool(kwargs.pop("same_weight", True)),
        )
    if cipher in _spn7 and method == "linear-hull":
        from . import spn_hull

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        return spn_hull.estimate_linear_hull(
            cipher,
            rounds,
            input_mask=_mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None))),
            output_mask=_mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None))),
            max_trails=int(kwargs.pop("max_trails", 12)),
            timeout=timeout,
            workers=int(kwargs.pop("workers", 4)),
            same_weight=bool(kwargs.pop("same_weight", True)),
        )
    if cipher in _spn7 and method == "zero-correlation-linear":
        from . import zero_correlation

        def _mask(value):
            if value in (None, ""):
                return None
            return int(value, 16) if isinstance(value, str) else int(value)

        in_m = _mask(kwargs.pop("input_mask", kwargs.pop("input_diff", None)))
        out_m = _mask(kwargs.pop("output_mask", kwargs.pop("output_diff", None)))
        if in_m is None or out_m is None:
            return zero_correlation.search_single_bit(
                cipher, rounds,
                max_pairs=int(kwargs.pop("max_pairs", 64)),
                seed=int(kwargs.pop("seed", 0)),
                timeout=min(float(timeout), 5.0),
                workers=int(kwargs.pop("workers", 4)),
            )
        return zero_correlation.check_for(
            cipher, rounds, in_m, out_m, timeout=timeout, workers=int(kwargs.pop("workers", 4))
        ).as_dict()
    if cipher == "speck" and method == "rotational-xor":
        from . import rotational_xor

        return rotational_xor.evaluate_speck32_rx(
            rounds=rounds,
            gamma=int(kwargs.pop("gamma", 1)),
            samples=int(kwargs.pop("samples", 4096)),
            seed=int(kwargs.pop("seed", 42)),
        )
    if cipher == "blake3" and method in ("hash-differential", "differential"):
        from . import frontier_ciphers

        return frontier_ciphers.analyze_blake3_diff(
            rounds=rounds,
            samples=int(kwargs.pop("samples", 64)),
            seed=int(kwargs.pop("seed", 42)),
        )
    if cipher == "siphash" and method == "differential":
        from . import frontier_ciphers

        return frontier_ciphers.analyze_siphash_diff(
            rounds=rounds,
            samples=int(kwargs.pop("samples", 64)),
            seed=int(kwargs.pop("seed", 42)),
        )
    if cipher == "deoxys-bc" and method == "differential":
        from . import frontier_ciphers

        return frontier_ciphers.analyze_deoxys_active(
            rounds=rounds,
            related_tweakey=bool(kwargs.pop("related_tweakey", True)),
            tweakey_words=int(kwargs.pop("tweakey_words", 2)),
            timeout=timeout,
        )
    if cipher == "poseidon2" and method in ("algebraic-cico", "cico"):
        from . import frontier_ciphers

        return frontier_ciphers.analyze_poseidon2_cico(
            rounds_full=int(kwargs.pop("rounds_full", 2)),
            rounds_partial=int(kwargs.pop("rounds_partial", max(1, rounds - 2))),
            p=int(kwargs.pop("p", 257)),
            alpha=int(kwargs.pop("alpha", 3)),
        )
    if cipher in ("speck", "alzette") and method == "linear":
        from . import cipher_ir

        dag = cipher_ir.build_speck32_dag(rounds=rounds) if cipher == "speck" else cipher_ir.build_alzette_dag(rounds=rounds)
        return dag.search_linear(timeout=timeout, workers=int(kwargs.pop("workers", 4)))
    if cipher == "ascon" and method == "integral":
        from . import nextgen_primitives as ngp

        return ngp.sponge_truncated_collision_and_zerosum(
            "ascon",
            trunc_bits=int(kwargs.pop("trunc_bits", 16)),
            zero_sum_rounds=rounds,
            seed=int(kwargs.pop("seed", 42)),
        )
    if cipher == "poly1305" and method in ("algebraic-forgery", "differential"):
        from . import frontier_ciphers

        return frontier_ciphers.analyze_poly1305_nonce_reuse(seed=int(kwargs.pop("seed", 42)))
    if cipher == "qarma64" and method == "differential":
        from . import frontier_ciphers

        return frontier_ciphers.analyze_qarma64_audit(
            rounds=rounds, samples=int(kwargs.pop("samples", 64)), seed=int(kwargs.pop("seed", 42))
        )
    if cipher == "serpent" and method == "differential":
        from . import frontier_ciphers

        return frontier_ciphers.analyze_serpent_sboxes(rounds=rounds)
    if cipher == "lowmc" and method in ("integral", "differential"):
        from . import frontier_ciphers

        return frontier_ciphers.analyze_lowmc_algebraic(rounds=rounds)
    raise NotImplementedError(
        f"search '{method}' for '{cipher}' is not implemented yet; "
        f"see `symagent methods` for the current matrix"
    )
