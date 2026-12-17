"""Capability matrix for research planning.

Borrowed from CLAASP/OCP: keep algorithm/model/backend/verifier metadata in one
place so the LLM, CLI and Web use the same "what can this platform actually do"
view instead of guessing from prose.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

CAPABILITIES: List[Dict[str, Any]] = [
    {
        "cipher": "present", "method": "differential", "engine": "sat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "present_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "present_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "differential", "engine": "smt",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "present_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "differential", "engine": "milp",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "present_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "differential-linear", "engine": "spn-beam",
        "kind": "differential-linear-characteristic", "fixed_endpoints": True,
        "verifier": "differential_linear.plan", "status": "implemented-heuristic",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "boomerang", "engine": "spn-beam",
        "kind": "boomerang-characteristic", "fixed_endpoints": True,
        "verifier": "boomerang.plan", "status": "implemented-heuristic",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "key-recovery", "engine": "planner",
        "kind": "recovery-plan", "fixed_endpoints": True,
        "verifier": "key_recovery.plan_from_trail", "status": "implemented-planner",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "impossible-differential", "engine": "cpsat-proof",
        "kind": "impossible-proof", "fixed_endpoints": True,
        "verifier": "impossible.check_for", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "linear", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "present_linear.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "integral", "engine": "division-property",
        "kind": "division-property", "fixed_endpoints": True,
        "verifier": "division.search_for", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "integral", "engine": "empirical",
        "kind": "integral-empirical", "fixed_endpoints": True,
        "verifier": "integral_eval.evaluate", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "differential-hull", "engine": "cpsat",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "present_hull.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "linear-hull", "engine": "cpsat",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "present_linear_hull.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gift", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "gift_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gift", "method": "differential-linear", "engine": "spn-beam",
        "kind": "differential-linear-characteristic", "fixed_endpoints": True,
        "verifier": "differential_linear.plan", "status": "implemented-heuristic",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "boomerang", "engine": "spn-beam",
        "kind": "boomerang-characteristic", "fixed_endpoints": True,
        "verifier": "boomerang.plan", "status": "implemented-heuristic",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "key-recovery", "engine": "planner",
        "kind": "recovery-plan", "fixed_endpoints": True,
        "verifier": "key_recovery.plan_from_trail", "status": "implemented-planner",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "impossible-differential", "engine": "cpsat-proof",
        "kind": "impossible-proof", "fixed_endpoints": True,
        "verifier": "impossible.check_for", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "linear", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "gift_linear.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gift", "method": "integral", "engine": "division-property",
        "kind": "division-property", "fixed_endpoints": True,
        "verifier": "division.search_for", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "integral", "engine": "empirical",
        "kind": "integral-empirical", "fixed_endpoints": True,
        "verifier": "integral_eval.evaluate", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "differential-hull", "engine": "cpsat",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "gift_hull.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gift", "method": "linear-hull", "engine": "cpsat",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "gift_linear_hull.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "present", "method": "linear-hull", "engine": "trail-graph",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "trail_graph.analyze", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gift", "method": "linear-hull", "engine": "trail-graph",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "trail_graph.analyze", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gift", "method": "sample", "engine": "torch",
        "kind": "monte-carlo", "fixed_endpoints": True,
        "verifier": "gpu_gift.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "simon", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "simon_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "simon", "method": "differential-hull", "engine": "cpsat",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "simon_hull.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "simon", "method": "linear", "engine": "cpsat-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "simon_linear.simon_search", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 32 SIMON32/64 (or 36/44/54/72 SIMON48..128) rounds; characteristic linear trail; structural sign ignores round-key parity",
        "direct_pilot": True,
    },
    {
        "cipher": "simon", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "reference code -> symbolic bit-expression DAG -> CP-SAT linear model; reduced-round SIMON characteristic linear trail",
        "direct_pilot": False,
    },
    {
        "cipher": "sm4", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "sm4_diff.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "sm4", "method": "differential-hull", "engine": "cpsat",
        "kind": "hull-lower-bound", "fixed_endpoints": True,
        "verifier": "sm4_hull.estimate", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "sm4", "method": "linear", "engine": "cpsat-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "sm4_linear.sm4_search", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 32 SM4 rounds; characteristic linear trail (8-bit S-box LAT; rounds<4 admit zero-weight word-shift trails)",
        "direct_pilot": True,
    },
    {
        "cipher": "speck", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "arx.verify_speck_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "speck", "method": "linear", "engine": "cpsat-arx-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "arx_linear.speck_search", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 27 SPECK64/128 (or 22 SPECK32/64) rounds; characteristic linear trail",
        "direct_pilot": True,
    },
    {
        "cipher": "speck", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "reference code -> symbolic bit-expression DAG -> CP-SAT linear model; reduced-round SPECK characteristic linear trail",
        "direct_pilot": False,
    },
    {
        "cipher": "rectangle", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "skinny", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "led", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "midori", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "rectangle", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_linear_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "rectangle", "method": "integral", "engine": "division-property",
        "kind": "division-property", "fixed_endpoints": True,
        "verifier": "division.search_for", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "rectangle", "method": "differential-linear", "engine": "spn-beam",
        "kind": "differential-linear-characteristic", "fixed_endpoints": True,
        "verifier": "differential_linear.plan", "status": "implemented-heuristic",
        "direct_pilot": False,
    },
    {
        "cipher": "rectangle", "method": "boomerang", "engine": "spn-beam",
        "kind": "boomerang-characteristic", "fixed_endpoints": True,
        "verifier": "boomerang.plan", "status": "implemented-heuristic",
        "direct_pilot": False,
    },
    {
        "cipher": "rectangle", "method": "key-recovery", "engine": "planner",
        "kind": "recovery-plan", "fixed_endpoints": True,
        "verifier": "key_recovery.plan_from_trail", "status": "implemented-planner",
        "direct_pilot": False,
    },
    {
        "cipher": "rectangle", "method": "impossible-differential", "engine": "cpsat-proof",
        "kind": "impossible-proof", "fixed_endpoints": True,
        "verifier": "impossible.check_for", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "present", "method": "impossible-differential", "engine": "auto-mitm",
        "kind": "impossible-auto-proof", "fixed_endpoints": False,
        "verifier": "impossible.auto_search", "status": "implemented",
        "model_boundary": "ternary miss-in-the-middle pattern search + bounded exact CP-SAT endpoint scan fallback + exact DDT/CP-SAT infeasibility certificate over N rounds",
        "direct_pilot": False,
    },
    {
        "cipher": "gift", "method": "impossible-differential", "engine": "auto-mitm",
        "kind": "impossible-auto-proof", "fixed_endpoints": False,
        "verifier": "impossible.auto_search", "status": "implemented",
        "model_boundary": "ternary miss-in-the-middle pattern search + bounded exact CP-SAT endpoint scan fallback + exact DDT/CP-SAT infeasibility certificate over N rounds",
        "direct_pilot": False,
    },
    {
        "cipher": "rectangle", "method": "impossible-differential", "engine": "auto-mitm",
        "kind": "impossible-auto-proof", "fixed_endpoints": False,
        "verifier": "impossible.auto_search", "status": "implemented",
        "model_boundary": "ternary miss-in-the-middle pattern search + bounded exact CP-SAT endpoint scan fallback + exact DDT/CP-SAT infeasibility certificate over N rounds",
        "direct_pilot": False,
    },
    {
        "cipher": "skinny", "method": "impossible-differential", "engine": "auto-mitm",
        "kind": "impossible-auto-proof", "fixed_endpoints": False,
        "verifier": "impossible.auto_search", "status": "implemented",
        "model_boundary": "ternary miss-in-the-middle pattern search + bounded exact CP-SAT endpoint scan fallback + exact DDT/CP-SAT infeasibility certificate over N rounds",
        "direct_pilot": False,
    },
    {
        "cipher": "led", "method": "impossible-differential", "engine": "cpsat-proof",
        "kind": "impossible-proof", "fixed_endpoints": True,
        "verifier": "impossible.check_for", "status": "implemented",
        "model_boundary": "fixed input/output differential DDT/linear-layer CP-SAT infeasibility proof",
        "direct_pilot": False,
    },
    {
        "cipher": "led", "method": "impossible-differential", "engine": "auto-mitm",
        "kind": "impossible-auto-proof", "fixed_endpoints": False,
        "verifier": "impossible.auto_search", "status": "implemented",
        "model_boundary": "ternary miss-in-the-middle pattern search + bounded exact CP-SAT endpoint scan fallback over N rounds",
        "direct_pilot": False,
    },
    {
        "cipher": "midori", "method": "impossible-differential", "engine": "cpsat-proof",
        "kind": "impossible-proof", "fixed_endpoints": True,
        "verifier": "impossible.check_for", "status": "implemented",
        "model_boundary": "fixed input/output differential DDT/linear-layer CP-SAT infeasibility proof",
        "direct_pilot": False,
    },
    {
        "cipher": "midori", "method": "impossible-differential", "engine": "auto-mitm",
        "kind": "impossible-auto-proof", "fixed_endpoints": False,
        "verifier": "impossible.auto_search", "status": "implemented",
        "model_boundary": "ternary miss-in-the-middle pattern search + bounded exact CP-SAT endpoint scan fallback over N rounds",
        "direct_pilot": False,
    },
    {
        "cipher": "skinny", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_linear_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "led", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_linear_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "midori", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_linear_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "twine", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "twine_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "twine", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "twine_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "alzette", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "alzette_trail.verify_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "alzette", "method": "linear", "engine": "cpsat-arx-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "arx_linear.alzette_search", "status": "implemented",
        "scope": "component",
        "model_boundary": "first N of 4 Alzette ARX-box rounds; characteristic linear trail",
        "direct_pilot": True,
    },
    {
        "cipher": "xoodoo", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "xoodoo_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "tea", "method": "differential", "engine": "cpsat-carry",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "arx_trails.tea_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "tea", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 32 TEA cycles (2N Feistel half-rounds); bit-expr characteristic linear circuit with Kogge-Stone additions",
        "direct_pilot": True,
    },
    {
        "cipher": "xtea", "method": "differential", "engine": "cpsat-carry",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "arx_trails.xtea_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "xtea", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 32 XTEA cycles (2N Feistel half-rounds); bit-expr characteristic linear circuit",
        "direct_pilot": True,
    },
    {
        "cipher": "hight", "method": "differential", "engine": "cpsat-carry",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "arx_trails.hight_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "clefia", "method": "differential", "engine": "cpsat-byte-ddt",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "clefia_trail.search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "camellia", "method": "differential", "engine": "cpsat-byte-ddt",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "camellia_trail.search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "belt", "method": "differential", "engine": "cpsat-arx-byte",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "belt_trail.search", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "gimli", "method": "differential", "engine": "cpsat-boolean",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "gimli_trail.search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "gimli", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 24 Gimli permutation rounds; bit-expr characteristic linear circuit (AND gates; OR lowered to XOR+AND)",
        "direct_pilot": True,
    },
    {
        "cipher": "sha3", "method": "differential", "engine": "cpsat-5bit",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "sha3_trail.verify_trail", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "zuc", "method": "differential", "engine": "cpsat-arx-sbox",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "zuc_trail.search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "chacha20", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "stream_qr.verify_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "chacha20", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "component",
        "model_boundary": "one ChaCha20 quarter-round (component); bit-expr characteristic linear circuit; not the full stream cipher",
        "direct_pilot": True,
    },
    {
        "cipher": "salsa20", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "stream_qr.verify_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "salsa20", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "component",
        "model_boundary": "one Salsa20 quarter-round (component); bit-expr characteristic linear circuit; not the full stream cipher",
        "direct_pilot": True,
    },
    {
        "cipher": "grain-128", "method": "differential", "engine": "cpsat-boolean",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "boolean_trails.grain_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "grain-128aead", "method": "differential", "engine": "cpsat-boolean",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "boolean_trails.grain_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "trivium", "method": "differential", "engine": "cpsat-boolean",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "boolean_trails.trivium_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "ascon", "method": "linear", "engine": "cpsat-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "ascon_trail.verify_linear_trail", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 12 Ascon permutation rounds",
        "direct_pilot": True,
    },
    {
        "cipher": "photon", "method": "linear", "engine": "cpsat-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "photon_trail.verify_linear_trail", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 12 PHOTON-256 permutation rounds",
        "direct_pilot": True,
    },
    {
        "cipher": "xoodoo", "method": "linear", "engine": "cpsat-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "xoodoo_trail.verify_linear_trail", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 12 Xoodoo rounds; chi LAT + theta/rho",
        "direct_pilot": True,
    },
    {
        "cipher": "sha3", "method": "linear", "engine": "cpsat-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "sha3_trail.verify_linear_trail", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 24 Keccak-f[1600] rounds; chi LAT + theta/rho/pi",
        "direct_pilot": False,
    },
    {
        "cipher": "photon", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "photon_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "prince", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "prince_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "ascon", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "ascon_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "des", "method": "differential", "engine": "ddt-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "des_trail.verify_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "craft", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "craft_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "piccolo", "method": "differential", "engine": "ddt-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "piccolo_trail.verify_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "warp", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "warp_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "warp", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "warp_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "lblock", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "lblock_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "lblock", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "lblock_trail.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "lea", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "arx_ciphers.verify_lea_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "lea", "method": "linear", "engine": "cpsat-arx-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "arx_linear.lea_search", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 24 LEA-128 (or 28/32 LEA-192/256) rounds; characteristic linear trail; round keys ignored in masks",
        "direct_pilot": True,
    },
    {
        "cipher": "lea", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "reference code -> symbolic bit-expression DAG -> CP-SAT linear model; reduced-round LEA characteristic linear trail",
        "direct_pilot": False,
    },
    {
        "cipher": "cham", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "arx_ciphers.verify_cham_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "cham", "method": "linear", "engine": "cpsat-arx-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "arx_linear.cham_search", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N CHAM-128/128 rounds; characteristic linear trail",
        "direct_pilot": True,
    },
    {
        "cipher": "sparx", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "arx_ciphers.verify_sparx_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "sparx", "method": "linear", "engine": "cpsat-arx-linear",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "arx_linear.sparx_search", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "first N of 24 ARX rounds (SPARX-64/128) or 32/40 (SPARX-128/128, SPARX-128/256); characteristic linear trail",
        "direct_pilot": True,
    },
    {
        "cipher": "sparx", "method": "linear", "engine": "bit-expr",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "bit_expr.search_linear", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": "reference code -> symbolic bit-expression DAG -> CP-SAT linear model; reduced-round SPARX characteristic linear trail",
        "direct_pilot": False,
    },
    {
        "cipher": "md5", "method": "hash-differential", "engine": "hashlib-sampling",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "hash_diff.sample_hash_differential", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "md5", "method": "message-modification", "engine": "python-md5-trace",
        "kind": "message-modification", "fixed_endpoints": True,
        "verifier": "hash_diff.modify_md5_word", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "sha512", "method": "message-modification", "engine": "python-sha512-trace",
        "kind": "message-modification", "fixed_endpoints": True,
        "verifier": "hash_diff.modify_sha512_word", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "sha256", "method": "message-modification", "engine": "python-sha256-trace",
        "kind": "message-modification", "fixed_endpoints": True,
        "verifier": "hash_diff.modify_sha256_word", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "sha256", "method": "hash-differential", "engine": "hashlib-sampling",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "hash_diff.sample_hash_differential", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "sha512", "method": "hash-differential", "engine": "hashlib-sampling",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "hash_diff.sample_hash_differential", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "sha1", "method": "message-modification", "engine": "python-sha1-trace",
        "kind": "message-modification", "fixed_endpoints": True,
        "verifier": "hash_diff.modify_sha1_word", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "sha1", "method": "hash-differential", "engine": "hashlib-sampling",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "hash_diff.sample_hash_differential", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "sm3", "method": "message-modification", "engine": "python-sm3-trace",
        "kind": "message-modification", "fixed_endpoints": True,
        "verifier": "hash_diff.modify_sm3_word", "status": "implemented-partial",
        "direct_pilot": False,
    },
    {
        "cipher": "sm3", "method": "hash-differential", "engine": "hashlib-sampling",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "hash_diff.sample_hash_differential", "status": "implemented-empirical",
        "direct_pilot": False,
    },
    {
        "cipher": "aes", "method": "differential", "engine": "cpsat-active",
        "kind": "active-sbox", "fixed_endpoints": True,
        "verifier": "aes_active.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "linear", "engine": "cpsat-active",
        "kind": "active-sbox-linear-bound", "fixed_endpoints": False,
        "verifier": "aes_active.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "integral", "engine": "square-integral",
        "kind": "integral-key-recovery", "fixed_endpoints": True,
        "verifier": "aes_integral.verify_attack", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": (
            "4-round AES-128 (3 full rounds + final round without MixColumns): "
            "classic Square/integral key recovery recovers the last-round key and "
            "inverts the AES-128 key schedule; not 5..10 or full 10-round AES"
        ),
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "key-recovery", "engine": "square-integral",
        "kind": "integral-key-recovery", "fixed_endpoints": True,
        "verifier": "aes_integral.verify_attack", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": (
            "4-round AES-128 (3 full rounds + final round without MixColumns): "
            "runnable key-recovery view of the classic Square/integral attack; "
            "not 5..10 or full 10-round AES"
        ),
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "fault-analysis", "engine": "single-bit-dfa",
        "kind": "dfa-key-recovery", "fixed_endpoints": True,
        "verifier": "aes_fault.verify_fault_attack", "status": "implemented",
        "scope": "fault-model",
        "model_boundary": (
            "Full 10-round AES-128 key recovery under an explicit single-bit fault "
            "model at the input to the final round SubBytes layer (after round-9 "
            "AddRoundKey); NOT a black-box break of standard AES"
        ),
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "blackbox-campaign", "engine": "campaign-audit",
        "kind": "blackbox-campaign", "fixed_endpoints": False,
        "verifier": "aes_blackbox_campaign.verify_campaign", "status": "implemented",
        "scope": "black-box-campaign",
        "model_boundary": (
            "Single-key black-box 10-round AES-128 method-combination exploration; "
            "runs 10-round integral/wide-trail probes and local-inversion audit; "
            "finds no practical black-box key recovery, recovers no key, and is "
            "NOT a full AES break"
        ),
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "method-transfer", "engine": "transfer-lab",
        "kind": "method-transfer", "fixed_endpoints": False,
        "verifier": "aes_method_transfer.verify_transfer_lab", "status": "implemented",
        "scope": "black-box-negative",
        "model_boundary": (
            "Cross-cipher method-transfer probes on AES-128 (cube, yoyo, subspace "
            "trail, value-MITM dependency, bounded SAT); all probes reproduce only "
            "limited-round behavior, recover no 10-round key, and are NOT a black-box AES break"
        ),
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "retracing-boomerang", "engine": "retracing-boomerang-yoyo",
        "kind": "reduced-round-key-recovery", "fixed_endpoints": True,
        "verifier": "aes_retracing_boomerang.verify_attack", "status": "implemented",
        "scope": "reduced-round",
        "model_boundary": (
            "5/10-round AES-128 retracing boomerang / yoyo key recovery in the "
            "adaptive chosen-plaintext/ciphertext model (public EUROCRYPT 2020 / "
            "J. Cryptol. 2024 baseline reproduction); NOT 10-round/full AES"
        ),
        "direct_pilot": True,
    },
]


def _all_cipher_meta() -> Dict[str, Dict[str, Any]]:
    """Return slug -> {family, structure} from the YAML cipher KB."""
    from .config import KB_DIR

    import yaml

    out: Dict[str, Dict[str, Any]] = {}
    for path in sorted((KB_DIR / "ciphers").glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        row = doc.get("cipher") or {}
        slug = str(row.get("slug") or "").strip()
        if slug:
            out[slug] = {
                "family": str(row.get("family") or ""),
                "structure": str(row.get("structure") or ""),
            }
    return out


def _all_cipher_slugs() -> List[str]:
    """Return every cipher/permutation slug present in the YAML KB."""
    return list(_all_cipher_meta().keys())


# Every cipher can at least run the reference-vector check and the structural
# component check.  These are verification capabilities, not claims of a
# differential/linear search for that cipher.
for _slug in _all_cipher_slugs():
    CAPABILITIES.append({
        "cipher": _slug, "method": "vector-verify", "engine": "reference-impl",
        "kind": "known-answer", "fixed_endpoints": True,
        "verifier": "health.verify_vectors", "status": "implemented",
        "direct_pilot": False,
    })
    CAPABILITIES.append({
        "cipher": _slug, "method": "component-check", "engine": "python",
        "kind": "sbox-ddt-lat", "fixed_endpoints": True,
        "verifier": "components.check_cipher", "status": "implemented",
        "direct_pilot": False,
    })

# Explicit scope metadata for structural models whose executable boundary is
# reduced-round or component-level.  This keeps the platform audit honest:
# "43 structural models" does not mean 43 full-cipher characteristic models.
_MODEL_SCOPES = {
    "tea": ("reduced-round", "first N cycles (2N Feistel rounds)"),
    "xtea": ("reduced-round", "first N cycles (2N Feistel rounds)"),
    "hight": ("reduced-round", "first N of 31 regular rounds after whitening"),
    "clefia": ("reduced-round", "first N GFN4 rounds; key schedule/whitening omitted"),
    "camellia": ("reduced-round", "first N Feistel rounds; FL/FL^-1 layers omitted"),
    "belt": ("reduced-round", "first N of 8 rounds; fixed reference key"),
    "gimli": ("reduced-round", "first N of 24 Gimli rounds"),
    "sha3": ("reduced-round", "first N of 24 Keccak-f[1600] rounds"),
    "grain-128": ("reduced-round", "first N of 256 initialization clocks"),
    "grain-128aead": ("reduced-round", "first N of 256 Grain-128 initialization clocks; AEAD framing not modelled"),
    "trivium": ("reduced-round", "first N of 1152 initialization clocks"),
    "xoodoo": ("reduced-round", "first N of 12 Xoodoo rounds"),
    "zuc": ("component", "single F-function call; LFSR not modelled"),
    "chacha20": ("component", "single quarter-round; not full 20-round stream cipher"),
    "salsa20": ("component", "single quarter-round; not full 20-round stream cipher"),
    "alzette": ("component", "4-round ARX box component"),
}
for _row in CAPABILITIES:
    _scope = _MODEL_SCOPES.get(str(_row.get("cipher")))
    if _scope and _row.get("method") == "differential" and str(_row.get("status", "")).startswith("implemented"):
        _row["scope"] = _scope[0]
        _row["model_boundary"] = _scope[1]

# Last-resort analysis tier: every reference implementation can be sampled for
# differential behaviour.  This is explicitly empirical and is not counted as a
# structural DDT/linear/CP-SAT model by the platform audit.
_STRUCTURAL = {
    row["cipher"] for row in CAPABILITIES
    if str(row.get("status", "")).startswith("implemented")
    and row.get("method") not in ("vector-verify", "component-check")
}
for _slug in _all_cipher_slugs():
    if _slug in _STRUCTURAL:
        continue
    CAPABILITIES.append({
        "cipher": _slug, "method": "sample", "engine": "reference-sampler",
        "kind": "monte-carlo", "fixed_endpoints": False,
        "verifier": "empirical.sample", "status": "implemented-empirical",
        "direct_pilot": False,
    })

# Generic method-family planners fill the remaining target families with an
# explicit planning layer (status=implemented-planner, kind=method-plan).  They
# are not characteristic searches or proofs and are reported separately.
from .coverage_targets import required_targets as _required_targets

_meta = _all_cipher_meta()
_covered: Dict[str, set] = {}
for _row in CAPABILITIES:
    if not str(_row.get("status", "")).startswith("implemented"):
        continue
    if _row.get("method") in ("sample", "vector-verify", "component-check"):
        continue
    _covered.setdefault(str(_row["cipher"]), set()).add(str(_row["method"]))
for _slug in _all_cipher_slugs():
    _info = _meta.get(_slug, {})
    _req = _required_targets(_slug, _info.get("family"), _info.get("structure"))
    for _target, _variants in _req.items():
        if any(v in _covered.get(_slug, set()) for v in _variants):
            continue
        _method = _variants[0]
        CAPABILITIES.append({
            "cipher": _slug, "method": _method, "engine": "method-planner",
            "kind": "method-plan", "fixed_endpoints": False,
            "verifier": "method_plans.plan", "status": "implemented-planner",
            "model_boundary": "generic planning layer only; no cipher-specific characteristic/proof",
            "direct_pilot": False,
        })
        _covered.setdefault(_slug, set()).add(_method)


def matrix() -> List[Dict[str, Any]]:
    return [dict(row) for row in CAPABILITIES]


def find(cipher: str, method: str,
         engine: Optional[str] = None) -> List[Dict[str, Any]]:
    out = []
    for row in CAPABILITIES:
        if row["cipher"] == cipher.lower() and row["method"] == method.lower():
            if engine is None or row["engine"] == engine.lower():
                out.append(dict(row))
    return out


def supported_plan_types() -> Dict[str, str]:
    return {
        "research": "已实现算法的单 trail 特征搜索",
        "hull": "PRESENT/GIFT/SIMON differential clustering 下界",
        "linear_hull": "PRESENT/GIFT linear clustering 下界",
        "sample": "GIFT-64 固定差分 Monte Carlo",
        "workspace_script": "workspace 中的 LLM/人工模型",
        "needs_model": "需要先实现模型的方向",
    }


def describe() -> str:
    lines = []
    for row in CAPABILITIES:
        lines.append(
            f"{row['cipher']:<8} {row['method']:<18} {row['engine']:<12} "
            f"{row['kind']:<18} {row['status']}"
        )
    return "\n".join(lines)
