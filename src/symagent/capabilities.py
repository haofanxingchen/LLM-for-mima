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
        "cipher": "speck", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "arx.verify_speck_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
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
        "cipher": "prince", "method": "differential", "engine": "cpsat",
        "kind": "characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "prince", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": True,
        "verifier": "spn_ciphers.verify_linear_trail", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "sm4", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "sm4_linear.sm4_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "simon", "method": "linear", "engine": "cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "simon_linear.simon_search", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "aes", "method": "integral", "engine": "division-property",
        "kind": "division-property", "fixed_endpoints": True,
        "verifier": "aes_division_property.prove_aes128_division_property_integral_barrier",
        "status": "implemented", "direct_pilot": False,
    },
    *[
        {
            "cipher": c_slug, "method": "differential", "engine": "cpsat",
            "kind": "characteristic", "fixed_endpoints": True,
            "verifier": f"{mod}.search", "status": "implemented",
            "direct_pilot": True,
        }
        for c_slug, mod in (
            ("camellia", "camellia_trail"),
            ("clefia", "clefia_trail"),
            ("belt", "belt_trail"),
            ("gimli", "gimli_trail"),
            ("xoodoo", "xoodoo_trail"),
            ("photon", "photon_trail"),
            ("sha3", "sha3_trail"),
            ("zuc", "zuc_trail"),
            ("tea", "arx_trails"),
            ("xtea", "arx_trails"),
            ("hight", "arx_trails"),
        )
    ],
    *[
        {
            "cipher": c_slug, "method": "linear", "engine": "cpsat",
            "kind": "linear-characteristic", "fixed_endpoints": True,
            "verifier": f"{mod}.verify_linear_trail", "status": "implemented",
            "direct_pilot": True,
        }
        for c_slug, mod in (
            ("xoodoo", "xoodoo_trail"),
            ("photon", "photon_trail"),
            ("sha3", "sha3_trail"),
        )
    ],
    *[
        {
            "cipher": c_slug, "method": "differential", "engine": "arx-dp-beam",
            "kind": "characteristic", "fixed_endpoints": False,
            "verifier": f"{mod}.verify_trail", "status": "implemented-heuristic",
            "direct_pilot": True,
        }
        for c_slug, mod in (
            ("alzette", "alzette_trail"),
            ("chacha20", "stream_qr"),
            ("salsa20", "stream_qr"),
        )
    ],
    *[
        {
            "cipher": c_slug, "method": "cube", "engine": "cube-blr",
            "kind": "cube-superpoly", "fixed_endpoints": True,
            "verifier": "stream_cube.analyze_cube", "status": "implemented",
            "direct_pilot": True,
        }
        for c_slug in ("trivium", "grain-128", "grain-128aead")
    ],
    *[
        entry
        for c_slug in ("sha256", "sha512")
        for entry in (
            {
                "cipher": c_slug, "method": "hash-differential", "engine": "compression-trace",
                "kind": "hash-differential", "fixed_endpoints": False,
                "verifier": "sha2_diff.verify_against_hashlib", "status": "implemented",
                "direct_pilot": True,
            },
            {
                "cipher": c_slug, "method": "message-modification", "engine": "step-solver",
                "kind": "message-modification", "fixed_endpoints": True,
                "verifier": "sha2_diff.single_step_message_modify", "status": "implemented",
                "direct_pilot": False,
            },
        )
    ],
    *[
        {
            "cipher": c_slug, "method": "zero-correlation-linear", "engine": "cpsat-proof",
            "kind": "zero-correlation-proof", "fixed_endpoints": True,
            "verifier": "zero_correlation.check_for", "status": "implemented",
            "direct_pilot": False,
        }
        for c_slug in ("present", "gift", "rectangle", "skinny", "led", "midori", "prince")
    ],
    {
        "cipher": "speck", "method": "rotational-xor", "engine": "rx-automaton",
        "kind": "rotational-xor-distinguisher", "fixed_endpoints": True,
        "verifier": "rotational_xor.evaluate_speck32_rx", "status": "implemented",
        "direct_pilot": True,
    },
    *[
        entry
        for c_slug in ("skinny", "led", "midori", "prince")
        for entry in (
            {
                "cipher": c_slug, "method": "integral", "engine": "division-property",
                "kind": "division-property", "fixed_endpoints": True,
                "verifier": "division.search_for", "status": "implemented",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "differential-linear", "engine": "spn-beam",
                "kind": "differential-linear-characteristic", "fixed_endpoints": True,
                "verifier": "differential_linear.plan", "status": "implemented-heuristic",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "boomerang", "engine": "spn-beam",
                "kind": "boomerang-characteristic", "fixed_endpoints": True,
                "verifier": "boomerang.plan", "status": "implemented-heuristic",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "key-recovery", "engine": "planner",
                "kind": "recovery-plan", "fixed_endpoints": True,
                "verifier": "key_recovery.plan_from_trail", "status": "implemented-planner",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "impossible-differential", "engine": "cpsat-proof",
                "kind": "impossible-proof", "fixed_endpoints": True,
                "verifier": "impossible.check_for", "status": "implemented",
                "direct_pilot": False,
            },
        )
    ],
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
        "cipher": "cham", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "arx_ciphers.verify_cham_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
    },
    {
        "cipher": "sparx", "method": "differential", "engine": "arx-dp-beam",
        "kind": "characteristic", "fixed_endpoints": False,
        "verifier": "arx_ciphers.verify_sparx_trail", "status": "implemented-heuristic",
        "direct_pilot": True,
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
        "cipher": "blake3", "method": "hash-differential", "engine": "arx-compression",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_blake3_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "siphash", "method": "differential", "engine": "arx-sipround",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_siphash_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "deoxys-bc", "method": "differential", "engine": "cpsat-tweakey",
        "kind": "active-sbox", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_deoxys_active", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "poseidon2", "method": "algebraic-cico", "engine": "fp-interpolation",
        "kind": "algebraic-cico", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_poseidon2_cico", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "speck", "method": "linear", "engine": "dag-cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "cipher_ir.build_speck32_dag", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "alzette", "method": "linear", "engine": "dag-cpsat",
        "kind": "linear-characteristic", "fixed_endpoints": False,
        "verifier": "cipher_ir.build_alzette_dag", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "ascon", "method": "integral", "engine": "zero-sum",
        "kind": "zero-sum-empirical", "fixed_endpoints": True,
        "verifier": "nextgen_primitives.sponge_truncated_collision_and_zerosum", "status": "implemented",
        "direct_pilot": False,
    },
    {
        "cipher": "poly1305", "method": "algebraic-forgery", "engine": "fp-algebra",
        "kind": "nonce-reuse-forgery", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_poly1305_nonce_reuse", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "qarma64", "method": "differential", "engine": "reflection-audit",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_qarma64_audit", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "serpent", "method": "differential", "engine": "sboxu-audit",
        "kind": "sbox-ccz-audit", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_serpent_sboxes", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "lowmc", "method": "integral", "engine": "higher-order-cube",
        "kind": "integral-exact", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_lowmc_algebraic", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "chacha20-poly1305", "method": "aead-nonce-reuse-forgery", "engine": "fp-algebra",
        "kind": "nonce-reuse-forgery", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_chacha20_poly1305_nonce_reuse", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "blake2s", "method": "hash-differential", "engine": "arx-compression-diff",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_blake2s_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "aria", "method": "differential", "engine": "involution-branch-audit",
        "kind": "wide-trail-branch-audit", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_aria_involutional", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "chaskey", "method": "differential-linear", "engine": "arx-dl-empirical",
        "kind": "differential-linear-empirical", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_chaskey_dl", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "ripemd128", "method": "hash-differential", "engine": "dual-line-arx-diff",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_ripemd128_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "rc5", "method": "differential", "engine": "ddr-arx-diff",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_rc5_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "noekeon", "method": "differential", "engine": "involution-sbox-audit",
        "kind": "structural-sbox-audit", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_noekeon_structure", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "simeck", "method": "differential", "engine": "and-rx-diff",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_simeck_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "kuznyechik", "method": "differential", "engine": "mds-sbox-audit",
        "kind": "wide-trail-mds-audit", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_kuznyechik_components", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "aes-gcm", "method": "aead-nonce-reuse-forgery", "engine": "gf128-algebra",
        "kind": "nonce-reuse-forgery", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_aes_gcm_forbidden", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "turboshake", "method": "hash-differential", "engine": "keccak12-diff",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_turboshake_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "blake2b", "method": "hash-differential", "engine": "arx64-compression-diff",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_blake2b_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "tinyjambu", "method": "differential", "engine": "nlfsr-diff",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_tinyjambu_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "sparkle", "method": "hash-differential", "engine": "alzette-sponge-diff",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_sparkle_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "anemoi", "method": "algebraic", "engine": "flystel-ao-audit",
        "kind": "algebraic-exact", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_anemoi_algebraic", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "aes-gcm-siv", "method": "aead-misuse-resistance", "engine": "polyval-siv",
        "kind": "nonce-misuse-audit", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_aes_gcm_siv_misuse", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "xchacha20", "method": "stream-differential", "engine": "hchacha20-diff",
        "kind": "stream-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_xchacha20_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "kangarootwelve", "method": "hash-differential", "engine": "keccak12-tree",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_kangarootwelve_tree", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "xoodyak", "method": "hash-differential", "engine": "cyclist-sponge",
        "kind": "hash-differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_xoodyak_cyclist", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "rc6", "method": "differential", "engine": "quad-ddr-diff",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_rc6_diff", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "magma", "method": "differential", "engine": "gost-sbox-audit",
        "kind": "structural-sbox-audit", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_magma_sboxes", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "twofish", "method": "differential", "engine": "key-dep-sbox-audit",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_twofish_structure", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "seed", "method": "differential", "engine": "feistel-avalanche",
        "kind": "differential-empirical", "fixed_endpoints": False,
        "verifier": "frontier_ciphers.analyze_seed_avalanche", "status": "implemented-empirical",
        "direct_pilot": True,
    },
    {
        "cipher": "griffin", "method": "algebraic", "engine": "horst-ao-audit",
        "kind": "algebraic-exact", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_griffin_algebraic", "status": "implemented",
        "direct_pilot": True,
    },
    {
        "cipher": "rescue-prime", "method": "algebraic", "engine": "marvellous-ao-audit",
        "kind": "algebraic-exact", "fixed_endpoints": True,
        "verifier": "frontier_ciphers.analyze_rescue_prime_algebraic", "status": "implemented",
        "direct_pilot": True,
    },
    *[
        entry
        for c_slug in ("mantis", "qarma64", "craft", "noekeon", "serpent", "gift-cofb", "photon", "spongent", "klein", "princev2", "qarmav2", "joltik", "pride")
        for entry in (
            *(
                [
                    {
                        "cipher": c_slug, "method": "differential", "engine": "cpsat",
                        "kind": "characteristic", "fixed_endpoints": True,
                        "verifier": "spn_ciphers.verify_trail", "status": "implemented",
                        "direct_pilot": True,
                    },
                ]
                if c_slug in ("mantis", "qarma64", "noekeon", "serpent", "gift-cofb", "spongent", "klein", "princev2", "qarmav2", "joltik", "pride")
                else []
            ),
            *(
                [
                    {
                        "cipher": c_slug, "method": "linear", "engine": "cpsat",
                        "kind": "linear-characteristic", "fixed_endpoints": True,
                        "verifier": "spn_ciphers.verify_linear_trail", "status": "implemented",
                        "direct_pilot": True,
                    },
                ]
                if c_slug in ("mantis", "qarma64", "craft", "noekeon", "serpent", "gift-cofb", "spongent", "klein", "princev2", "qarmav2", "joltik", "pride")
                else []
            ),
            {
                "cipher": c_slug, "method": "integral", "engine": "division-property",
                "kind": "division-property", "fixed_endpoints": True,
                "verifier": "division.search_for", "status": "implemented",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "impossible-differential", "engine": "cpsat-proof",
                "kind": "impossible-proof", "fixed_endpoints": True,
                "verifier": "impossible.check_for", "status": "implemented",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "zero-correlation-linear", "engine": "cpsat-proof",
                "kind": "zero-correlation-proof", "fixed_endpoints": True,
                "verifier": "zero_correlation.check_for", "status": "implemented",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "boomerang", "engine": "spn-beam",
                "kind": "boomerang-characteristic", "fixed_endpoints": True,
                "verifier": "boomerang.plan_for", "status": "implemented-heuristic",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "differential-linear", "engine": "spn-beam",
                "kind": "differential-linear-characteristic", "fixed_endpoints": True,
                "verifier": "differential_linear.plan_for", "status": "implemented-heuristic",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "key-recovery", "engine": "planner",
                "kind": "recovery-plan", "fixed_endpoints": True,
                "verifier": "key_recovery.plan_from_search", "status": "implemented-planner",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "differential-hull", "engine": "cpsat",
                "kind": "hull-lower-bound", "fixed_endpoints": True,
                "verifier": "spn_hull.estimate_diff_hull", "status": "implemented",
                "direct_pilot": True,
            },
            {
                "cipher": c_slug, "method": "linear-hull", "engine": "cpsat",
                "kind": "hull-lower-bound", "fixed_endpoints": True,
                "verifier": "spn_hull.estimate_linear_hull", "status": "implemented",
                "direct_pilot": True,
            },
        )
    ],
    *[
        entry
        for c_slug in ("rectangle", "skinny", "led", "midori", "prince")
        for entry in (
            {
                "cipher": c_slug, "method": "differential-hull", "engine": "cpsat",
                "kind": "hull-lower-bound", "fixed_endpoints": True,
                "verifier": "spn_hull.estimate_diff_hull", "status": "implemented",
                "direct_pilot": True,
            },
            {
                "cipher": c_slug, "method": "linear-hull", "engine": "cpsat",
                "kind": "hull-lower-bound", "fixed_endpoints": True,
                "verifier": "spn_hull.estimate_linear_hull", "status": "implemented",
                "direct_pilot": True,
            },
        )
    ],
    *[
        entry
        for c_slug in ("simon", "simeck", "tea", "xtea")
        for entry in (
            {
                "cipher": c_slug, "method": "linear", "engine": "cipherdag-cpsat",
                "kind": "linear-characteristic", "fixed_endpoints": True,
                "verifier": "cipher_ir.analyze_preset_dag", "status": "implemented",
                "direct_pilot": True,
            },
            {
                "cipher": c_slug, "method": "impossible-differential", "engine": "cipherdag-cpsat",
                "kind": "impossible-proof", "fixed_endpoints": True,
                "verifier": "cipher_ir.CipherDAG.check_impossible_differential", "status": "implemented",
                "direct_pilot": False,
            },
            {
                "cipher": c_slug, "method": "zero-correlation-linear", "engine": "cipherdag-cpsat",
                "kind": "zero-correlation-proof", "fixed_endpoints": True,
                "verifier": "cipher_ir.CipherDAG.check_zero_correlation", "status": "implemented",
                "direct_pilot": False,
            },
        )
    ],
    *[
        {
            "cipher": c_slug, "method": method, "engine": engine,
            "kind": kind, "fixed_endpoints": False,
            "verifier": "health.verify_vectors", "status": "implemented-empirical",
            "direct_pilot": True,
        }
        for c_slug, method, engine, kind in (
            ("snow-v", "correlation-audit", "aes-lfsr-audit", "stream-empirical"),
            ("rocca-s", "aead-differential", "aes-ni-aead-audit", "aead-empirical"),
            ("lol", "correlation-audit", "gf16-lfsr-aes-audit", "stream-empirical"),
            ("acorn", "cube-audit", "concat-lfsr-audit", "aead-empirical"),
            ("ripemd160", "hash-differential", "dual-line-arx-audit", "hash-differential-empirical"),
            ("groestl", "rebound-audit", "aes-like-pq-audit", "hash-differential-empirical"),
            ("jh", "rebound-audit", "e8-bijection-audit", "hash-differential-empirical"),
            ("skein", "rotational-audit", "threefish-ubi-audit", "hash-differential-empirical"),
            ("whirlpool", "rebound-audit", "w-cipher-mp-audit", "hash-differential-empirical"),
            ("streebog", "rebound-audit", "lpsx-gost-audit", "hash-differential-empirical"),
            ("lsh", "boomerang-audit", "wide-pipe-arx-audit", "hash-differential-empirical"),
            ("reinforced-concrete", "algebraic", "lookup-zk-audit", "algebraic-empirical"),
            ("haraka", "mitm-audit", "aes-ni-short-hash-audit", "hash-differential-empirical"),
            ("kasumi", "related-key-audit", "sandwich-fi-fo-audit", "block-empirical"),
            ("idea", "biclique-audit", "lai-massey-group-audit", "block-empirical"),
            ("blowfish", "birthday-audit", "key-dependent-feistel-audit", "block-empirical"),
            ("katan", "mitm-audit", "nlfsr-hardware-audit", "block-empirical"),
            ("mantis", "related-tweak-audit", "reflection-tbc-audit", "block-empirical"),
            ("aegis", "committing-audit", "aes-round-aead-audit", "aead-empirical"),
            ("gift-cofb", "forgery-audit", "gift128-cofb-audit", "aead-empirical"),
            ("snow-3g", "correlation-audit", "lfsr-fsm-dickson-audit", "stream-empirical"),
            ("rc4", "bias-audit", "ksa-prga-statistical-audit", "stream-empirical"),
            ("md4", "hash-differential", "md4-collision-audit", "hash-differential-empirical"),
            ("mimc", "algebraic", "low-degree-hod-audit", "algebraic-empirical"),
            ("elephant", "aead-differential", "spongent160-etm-audit", "aead-empirical"),
            ("isap", "sidechannel-aead-audit", "ascon-rekeying-audit", "aead-empirical"),
            ("photon-beetle", "aead-differential", "photon256-beetle-audit", "aead-empirical"),
            ("romulus", "related-tweak-audit", "skinny128-384plus-audit", "aead-empirical"),
            ("ocb3", "forgery-audit", "aes-ocb3-rfc7253-audit", "aead-empirical"),
            ("morus", "linear", "morus1280-keystream-bias-audit", "aead-empirical"),
            ("deoxys-ii", "aead-differential", "deoxys-bc-siv-audit", "aead-empirical"),
            ("misty1", "integral", "misty1-division-s7-s9-audit", "block-empirical"),
            ("3des", "meet-in-the-middle", "tdea-mitm-sweet32-audit", "block-empirical"),
            ("cast128", "differential", "cast128-feistel-audit", "block-empirical"),
            ("skipjack", "impossible-differential", "skipjack-ab-rule-audit", "block-empirical"),
            ("feal", "differential", "feal-diff-linear-audit", "block-empirical"),
            ("rabbit", "stream-distinguisher", "rabbit-rfc4503-bias-audit", "stream-empirical"),
            ("hc128", "stream-distinguisher", "hc128-table-leakage-audit", "stream-empirical"),
            ("sosemanuk", "stream-distinguisher", "sosemanuk-serpent24-fsm-audit", "stream-empirical"),
            ("mickey", "stream-distinguisher", "mickey2-irregular-clock-audit", "stream-empirical"),
            ("tiger", "hash-differential", "tiger192-collision-audit", "hash-empirical"),
            ("printcipher", "invariant-subspace", "printcipher48-subspace-audit", "block-empirical"),
            ("orthros", "prf-differential", "orthros128-dualbranch-audit", "prf-empirical"),
            ("khazad", "rebound", "khazad-involutive-mds-audit", "block-empirical"),
            ("threefish", "rotational-xor", "threefish-arx-tweak-audit", "block-empirical"),
            ("shacal2", "boomerang", "shacal2-sha256-bc-audit", "block-empirical"),
            ("poseidon", "algebraic", "poseidon-hades-cico-audit", "zk-empirical"),
            ("gmimc", "algebraic", "gmimc-erf-hod-audit", "zk-empirical"),
            ("monolith", "algebraic", "monolith64-bars-bricks-audit", "zk-empirical"),
            ("kreyvium", "cube-like", "kreyvium-fhe-superpoly-audit", "stream-empirical"),
            ("aes-cmac", "forgery-audit", "omac1-rfc4493-simon-audit", "mac-empirical"),
            ("hmac-sha256", "prf-differential", "hmac-sha256-rfc4231-audit", "mac-empirical"),
            ("ghash", "algebraic-forgery", "ghash-gf128-weak-key-audit", "mac-empirical"),
            ("aes-ccm", "aead-differential", "aes-ccm-rfc3610-audit", "aead-empirical"),
            ("aes-siv", "aead-misuse-resistance", "aes-siv-rfc5297-mrae-audit", "aead-empirical"),
            ("sm4-gcm", "aead-nonce-reuse-forgery", "sm4-gcm-rfc8998-audit", "aead-empirical"),
            ("rc2", "related-key-audit", "rc2-rfc2268-pitab-audit", "block-empirical"),
            ("md2", "hash-differential", "md2-rfc1319-pi-checksum-audit", "hash-empirical"),
            ("kiasu-bc", "related-tweak-audit", "kiasu-bc-tweakey-audit", "block-empirical"),
            ("forkskinny", "related-tweak-audit", "forkskinny-dualbranch-audit", "block-empirical"),
            ("saturnin", "boomerang-audit", "saturnin256-mds-pq-audit", "block-empirical"),
            ("pyjamask", "differential", "pyjamask128-bitslice-audit", "block-empirical"),
            ("subterranean", "algebraic", "subterranean257-chi-subspace-audit", "permutation-empirical"),
            ("pasta", "algebraic", "pasta3-fhe-feistel-audit", "stream-empirical"),
            ("aes-xts", "related-tweak-audit", "ieee1619-xts-tweak-audit", "block-empirical"),
            ("aes-kw", "forgery-audit", "rfc3394-keywrap-audit", "block-empirical"),
            ("hkdf-sha256", "prf-differential", "rfc5869-hkdf-extract-expand-audit", "mac-empirical"),
            ("hmac-sha512", "prf-differential", "rfc4231-hmac-sha512-audit", "mac-empirical"),
            ("cshake", "hash-differential", "sp800-185-cshake-keccak-audit", "hash-empirical"),
            ("kmac", "forgery-audit", "sp800-185-kmac-keccak-audit", "mac-empirical"),
            ("aes-ocb2", "aead-nonce-reuse-forgery", "crypto2019-ocb2-1query-forgery", "aead-empirical"),
            ("anubis", "rebound", "anubis128-involutive-mds-audit", "block-empirical"),
            ("safer", "differential", "safer-k64-pht-exp-audit", "block-empirical"),
            ("snow-2", "correlation-audit", "snow2-gf32-fsm-audit", "stream-empirical"),
            ("grain-v1", "cube-audit", "grainv1-lfsr-nfsr-audit", "stream-empirical"),
            ("spook", "related-tweak-audit", "clyde128-lbox-tbc-audit", "block-empirical"),
            ("speedy", "differential", "speedy192-6bit-lowlatency-audit", "block-empirical"),
            ("tip5", "algebraic", "tip5-goldilocks-lookup-audit", "zk-empirical"),
            ("aes-eax", "aead-differential", "fse2004-eax-omac-ctr-audit", "aead-empirical"),
            ("aes-kwp", "forgery-audit", "rfc5649-aes-kwp-padding-audit", "block-empirical"),
            ("aes-gmac", "algebraic-forgery", "sp800-38d-aes-gmac-nonce-audit", "mac-empirical"),
            ("hmac-sha1", "prf-differential", "rfc2202-hmac-sha1-audit", "mac-empirical"),
            ("pbkdf2-sha256", "prf-differential", "rfc8018-pbkdf2-sha256-audit", "mac-empirical"),
            ("shake256", "hash-differential", "fips202-shake256-keccak-audit", "hash-empirical"),
            ("tuplehash", "hash-differential", "sp800-185-tuplehash-audit", "hash-empirical"),
            ("parallelhash", "hash-differential", "sp800-185-parallelhash-audit", "hash-empirical"),
            ("desx", "meet-in-the-middle", "desx-fx-slide-quantum-audit", "block-empirical"),
            ("shacal1", "related-key-audit", "shacal1-sha1-bc-rectangle-audit", "block-empirical"),
            ("camellia-gcm", "aead-nonce-reuse-forgery", "rfc6367-camellia-gcm-audit", "aead-empirical"),
            ("aria-gcm", "aead-nonce-reuse-forgery", "rfc6209-aria-gcm-audit", "aead-empirical"),
            ("ascon-xof", "cube-audit", "sp800-232-ascon-xof128-audit", "hash-empirical"),
            ("mibs", "differential", "mibs64-feistel-sbox-audit", "block-empirical"),
            ("arion", "algebraic", "ccs2023-arion-gtds-cico-audit", "zk-empirical"),
            ("sm4-cmac", "forgery-audit", "gbt15852-sm4-cmac-omac1-audit", "mac-empirical"),
            ("sm4-ccm", "aead-differential", "rfc8998-sm4-ccm-cbc-ctr-audit", "aead-empirical"),
            ("sm4-xts", "related-tweak-audit", "gbt17964-sm4-xts-tweak-audit", "block-empirical"),
            ("hmac-sm3", "prf-differential", "gbt32905-hmac-sm3-audit", "mac-empirical"),
            ("hmac-sha3", "prf-differential", "fips202-hmac-sha3-keccak-audit", "mac-empirical"),
            ("hkdf-sha512", "prf-differential", "rfc5869-hkdf-sha512-audit", "mac-empirical"),
            ("pbkdf2-sha512", "prf-differential", "rfc8018-pbkdf2-sha512-audit", "mac-empirical"),
            ("camellia-cmac", "forgery-audit", "iso9797-camellia-cmac-audit", "mac-empirical"),
            ("aria-cmac", "forgery-audit", "ksx1213-aria-cmac-audit", "mac-empirical"),
            ("chacha12", "differential-linear", "chacha12-arx-pnb-audit", "stream-empirical"),
            ("chacha8", "differential-linear", "chacha8-arx-dl-frontier-audit", "stream-empirical"),
            ("salsa20-12", "differential-linear", "salsa20-12-estream-pnb-audit", "stream-empirical"),
            ("siphash-1-3", "differential-linear", "siphash13-arx-shortprf-audit", "mac-empirical"),
            ("kuznyechik-mgm", "aead-differential", "rfc9058-kuznyechik-mgm-audit", "aead-empirical"),
            ("hydra", "algebraic", "eurocrypt2023-hydra-rolling-audit", "zk-empirical"),
            ("zuc-256", "correlation-audit", "3gpp-5g-zuc256-lfsr-fsm-audit", "stream-empirical"),
            ("magma-mgm", "aead-differential", "rfc9058-magma-mgm64-audit", "aead-empirical"),
            ("aes-ocb1", "forgery-audit", "ccs2001-aes-ocb1-gray-audit", "aead-empirical"),
            ("aes-cbc-mac", "forgery-audit", "iso9797-ecbc-mac-extension-audit", "mac-empirical"),
            ("blake2bp", "hash-differential", "rfc7693-blake2bp-4way-tree-audit", "hash-empirical"),
            ("blake2sp", "hash-differential", "rfc7693-blake2sp-8way-tree-audit", "hash-empirical"),
            ("xoodyak-aead", "aead-differential", "nist-lwc-xoodyak-cyclist-aead-audit", "aead-empirical"),
            ("roadrunner", "differential", "lightsec2015-roadrunner-bitslice-audit", "block-empirical"),
            ("lilliput", "impossible-differential", "africacrypt2015-lilliput-egfn-audit", "block-empirical"),
            ("rescue-xlix", "algebraic", "eprint2020-rescue-xlix-stark-audit", "zk-empirical"),
            ("scrypt", "memory-hard-audit", "rfc7914-scrypt-romix-salsa208-audit", "kdf-empirical"),
            ("argon2", "memory-hard-audit", "rfc9106-argon2id-blamka-tmto-audit", "kdf-empirical"),
            ("xaes-256-gcm", "aead-differential", "c2sp2024-xaes256-gcm-192nonce-audit", "aead-empirical"),
            ("xchacha20-poly1305", "aead-differential", "ietf-xchacha20-poly1305-192nonce-audit", "aead-empirical"),
            ("aegis-256", "aead-differential", "rfc10032-aegis256-aesround-audit", "aead-empirical"),
            ("xsalsa20", "differential-linear", "nacl2008-xsalsa20-hsalsa-audit", "stream-empirical"),
            ("salsa20-8", "differential-linear", "fse2008-salsa20-8-pnb-dl-audit", "stream-empirical"),
            ("siphash-4-8", "differential-linear", "indocrypt2012-siphash48-arx-audit", "mac-empirical"),
            ("snow-v-gcm", "aead-differential", "tosc2019-snowv-gcm-5g-audit", "aead-empirical"),
            ("ascon-mac", "forgery-audit", "tosc2021-ascon-mac-prf-sponge-audit", "mac-empirical"),
            ("hkdf-sm3", "prf-differential", "rfc8998-hkdf-sm3-tls13-audit", "kdf-empirical"),
            ("sm4-gmac", "forgery-audit", "rfc8998-sm4-gmac-ghash-audit", "mac-empirical"),
            ("deoxys-i", "aead-differential", "joc2021-deoxys-i-tcb3-audit", "aead-empirical"),
            ("shake128", "hash-differential", "fips202-shake128-xof-sponge-audit", "hash-empirical"),
            ("hmac-md5", "forgery-audit", "rfc2202-hmac-md5-relatedkey-audit", "mac-empirical"),
            ("ascon-aead128", "aead-differential", "sp800-232-ascon-aead128-le-audit", "aead-empirical"),
            ("spritz", "statistical-distinguisher", "fse2016-spritz-rc4-bias-audit", "stream-empirical"),
            ("blake2x", "hash-differential", "blake2x-xof-parameter-domain-audit", "hash-empirical"),
            ("kbkdf-ctr", "prf-differential", "sp800-108-kbkdf-ctr-hmac-audit", "kdf-empirical"),
            ("kbkdf-cmac", "prf-differential", "sp800-108-kbkdf-ctr-cmac-audit", "kdf-empirical"),
            ("hkdf-sha384", "prf-differential", "rfc8446-hkdf-sha384-tls13-audit", "kdf-empirical"),
            ("hmac-sha384", "forgery-audit", "rfc4231-hmac-sha384-cnsa-audit", "mac-empirical"),
            ("pbkdf2-sha1", "kdf-bruteforce-audit", "rfc6070-pbkdf2-sha1-wpa2-audit", "kdf-empirical"),
            ("sha384", "hash-differential", "fips180-4-sha384-trunc-audit", "hash-empirical"),
            ("sha512-256", "hash-differential", "fips180-4-sha512-256-trunc-audit", "hash-empirical"),
            ("aes-cfb", "mode-audit", "sp800-38a-aes-cfb128-malleability-audit", "block-empirical"),
            ("aes-ofb", "mode-audit", "sp800-38a-aes-ofb-keystream-audit", "block-empirical"),
            ("camellia-ccm", "aead-differential", "rfc5528-camellia-ccm-audit", "aead-empirical"),
            ("aria-ccm", "aead-differential", "rfc6209-aria-ccm-audit", "aead-empirical"),
            ("sm4-cfb", "mode-audit", "gbt17964-sm4-cfb128-audit", "block-empirical"),
            ("polyval", "forgery-audit", "rfc8452-polyval-gf128-universal-hash-audit", "mac-empirical"),
            ("siphash-128", "differential-linear", "siphash24-128-double-finalization-audit", "mac-empirical"),
            ("ascon-hash256", "sponge-collision", "sp800-232-ascon-hash256-le-audit", "hash-empirical"),
            ("ascon-xof128", "sponge-collision", "sp800-232-ascon-xof128-le-audit", "hash-empirical"),
            ("blake3-keyed", "forgery-audit", "blake3-keyed-mac-domain-flag-audit", "mac-empirical"),
            ("blake3-kdf", "prf-differential", "blake3-derive-key-two-stage-kdf-audit", "kdf-empirical"),
            ("blake2b-mac", "forgery-audit", "rfc7693-blake2b-keyed-mac-audit", "mac-empirical"),
            ("blake2s-mac", "forgery-audit", "rfc7693-blake2s-keyed-mac-audit", "mac-empirical"),
            ("sha224", "hash-differential", "fips180-4-sha224-trunc-iv-audit", "hash-empirical"),
            ("sha512-224", "hash-differential", "fips180-4-sha512-224-lenext-immune-audit", "hash-empirical"),
            ("hmac-sha224", "forgery-audit", "rfc4231-hmac-sha224-prf-audit", "mac-empirical"),
            ("hkdf-sha1", "prf-differential", "rfc5869-hkdf-sha1-legacy-kdf-audit", "kdf-empirical"),
            ("cmac-tdes", "forgery-audit", "sp800-38b-cmac-tdes-64bit-birthday-audit", "mac-empirical"),
            ("aes-cbc", "mode-audit", "vaudenay-aes-cbc-padding-oracle-etm-audit", "block-empirical"),
            ("aes-ctr", "mode-audit", "sp800-38a-aes-ctr-malleability-ttp-audit", "block-empirical"),
            ("sm4-cbc", "mode-audit", "gbt17964-sm4-cbc-padding-oracle-audit", "block-empirical"),
            ("sm4-ctr", "mode-audit", "gbt17964-sm4-ctr-counter-mode-audit", "block-empirical"),
            ("sm4-ofb", "mode-audit", "gbt17964-sm4-ofb-keystream-cycle-audit", "block-empirical"),
            ("camellia-xts", "mode-audit", "ieee1619-camellia-xts-cts-storage-audit", "block-empirical"),
            ("aria-xts", "mode-audit", "ksx1213-aria-xts-cts-storage-audit", "block-empirical"),
            ("ascon-cxof128", "sponge-collision", "sp800-232-ascon-cxof128-custom-domain-audit", "hash-empirical"),
            ("aes-ff1", "fpe-feistel-audit", "sp800-38g-rev1-aes-ff1-radix-audit", "block-empirical"),
            ("aegis-128", "linear-keystream-bias", "sac2013-aegis128-5state-linear-audit", "aead-empirical"),
            ("hchacha20", "differential-linear", "cfrg-hchacha20-subkey-prf-audit", "stream-empirical"),
            ("hsalsa20", "differential-linear", "nacl-hsalsa20-subkey-prf-audit", "stream-empirical"),
            ("kbkdf-fb", "prf-differential", "sp800-108-kbkdf-feedback-hmac-audit", "kdf-empirical"),
            ("kbkdf-dpi", "prf-differential", "sp800-108-kbkdf-double-pipeline-audit", "kdf-empirical"),
            ("sha3-224", "hash-differential", "fips202-sha3-224-keccak-sponge-audit", "hash-empirical"),
            ("hmac-ripemd160", "forgery-audit", "rfc2286-hmac-ripemd160-prf-audit", "mac-empirical"),
            ("camellia-cbc", "mode-audit", "rfc3713-camellia-cbc-padding-audit", "block-empirical"),
            ("camellia-ctr", "mode-audit", "rfc5528-camellia-ctr-malleability-audit", "block-empirical"),
            ("aria-cbc", "mode-audit", "rfc5794-aria-cbc-padding-audit", "block-empirical"),
            ("aria-ctr", "mode-audit", "rfc5794-aria-ctr-malleability-audit", "block-empirical"),
            ("seed-cbc", "mode-audit", "rfc4196-seed-cbc-padding-audit", "block-empirical"),
            ("chaskey-8", "differential-linear", "eurocrypt2016-chaskey8-partitioned-dl-audit", "mac-empirical"),
            ("zuc-eia3", "forgery-audit", "3gpp-ts35221-128eia3-zuc-mac-audit", "mac-empirical"),
            ("aes-cbc-cts", "mode-audit", "rfc3962-sp80038a-cbc-cs3-cts-audit", "block-empirical"),
            ("aes-ige", "mode-audit", "mtproto-aes-ige-garble-oracle-audit", "block-empirical"),
            ("aes-pcbc", "mode-audit", "kohl1989-kerberos-pcbc-swap-audit", "block-empirical"),
            ("sha3-384", "hash-differential", "fips202-sha3-384-keccak-sponge-audit", "hash-empirical"),
            ("sha3-512", "hash-differential", "fips202-sha3-512-keccak-sponge-audit", "hash-empirical"),
            ("hmac-sha3-512", "forgery-audit", "fips198-hmac-sha3-512-rate72-audit", "mac-empirical"),
            ("hkdf-sha224", "prf-differential", "rfc5869-hkdf-sha224-extract-expand-audit", "kdf-empirical"),
            ("pbkdf2-sha384", "kdf-bruteforce-audit", "rfc8018-pbkdf2-sha384-audit", "kdf-empirical"),
            ("camellia-cfb", "mode-audit", "iso10116-camellia-cfb128-audit", "block-empirical"),
            ("camellia-ofb", "mode-audit", "iso10116-camellia-ofb-keystream-audit", "block-empirical"),
            ("aria-cfb", "mode-audit", "ksx1213-aria-cfb128-audit", "block-empirical"),
            ("aria-ofb", "mode-audit", "ksx1213-aria-ofb-keystream-audit", "block-empirical"),
            ("seed-ctr", "mode-audit", "rfc4269-seed-ctr-counter-audit", "block-empirical"),
            ("seed-cmac", "forgery-audit", "iso9797-seed-cmac-omac1-audit", "mac-empirical"),
            ("snow-3g-uia2", "forgery-audit", "3gpp-ts35215-128uia2-snow3g-mac-audit", "mac-empirical"),
            ("kasumi-f9", "forgery-audit", "3gpp-ts35201-kasumi-f9-umts-mac-audit", "mac-empirical"),
            ("ascon-prf", "prf-differential", "ctrsa2024-ascon-prf-sponge-audit", "mac-empirical"),
            ("ascon-prfshort", "prf-differential", "ctrsa2024-ascon-prfshort-singleperm-audit", "mac-empirical"),
            ("xxtea", "differential", "yarrkov2010-xxtea-6cycle-cpa-audit", "block-empirical"),
            ("halfsiphash", "differential-linear", "halfsiphash24-32bit-arx-prf-audit", "mac-empirical"),
            ("rijndael-256", "integral", "africacrypt2008-rijndael256-9r-integral-audit", "block-empirical"),
            ("threefish-1024", "rotational-xor", "skein13-threefish1024-80r-arx-audit", "block-empirical"),
            ("aes-ff3-1", "fpe-feistel-audit", "crypto2017-ff3-1-split-tweak-slide-audit", "block-empirical"),
            ("sm4-cbc-cts", "mode-audit", "gbt17964-sm4-cbc-cs3-cts-audit", "block-empirical"),
            ("hmac-sha3-224", "forgery-audit", "fips198-hmac-sha3-224-rate144-audit", "mac-empirical"),
            ("hmac-sha3-384", "forgery-audit", "fips198-hmac-sha3-384-rate104-audit", "mac-empirical"),
            ("hkdf-sha3-256", "prf-differential", "rfc5869-hkdf-sha3-256-sponge-kdf-audit", "kdf-empirical"),
            ("pbkdf2-sha224", "kdf-bruteforce-audit", "rfc8018-pbkdf2-sha224-audit", "kdf-empirical"),
            ("pbkdf2-sm3", "kdf-bruteforce-audit", "gmt0004-pbkdf2-hmac-sm3-audit", "kdf-empirical"),
            ("des-cbc", "mode-audit", "fips81-des-cbc-sweet32-padding-audit", "block-empirical"),
            ("3des-cbc", "mode-audit", "ccs2016-sweet32-3des-cbc-64bit-audit", "block-empirical"),
            ("blowfish-cbc", "mode-audit", "ccs2016-sweet32-blowfish-cbc-64bit-audit", "block-empirical"),
            ("twofish-cbc", "mode-audit", "aes-finalist-twofish-cbc-padding-audit", "block-empirical"),
            ("serpent-cbc", "mode-audit", "aes-finalist-serpent-cbc-padding-audit", "block-empirical"),
    ("kuznyechik-cmac", "forgery-audit", "gost-r3413-kuznyechik-cmac-omac1-audit", "mac-empirical"),
    ("kuznyechik-ctr", "mode-audit", "gost-r3413-kuznyechik-ctr-stream-audit", "block-empirical"),
    ("kuznyechik-cbc", "mode-audit", "gost-r3413-kuznyechik-cbc-padding-audit", "block-empirical"),
    ("magma-cmac", "forgery-audit", "gost-r3413-magma-64bit-cmac-birthday-audit", "mac-empirical"),
    ("magma-ctr", "mode-audit", "gost-r3413-magma-64bit-ctr-audit", "block-empirical"),
    ("hmac-streebog", "forgery-audit", "rfc7836-hmac-streebog-256-512-audit", "mac-empirical"),
    ("sm4-siv", "mode-audit", "rfc5297-sm4-siv-nonce-misuse-resistant-audit", "aead-empirical"),
    ("sm4-ocb", "mode-audit", "rfc7253-sm4-ocb3-parallel-aead-audit", "aead-empirical"),
    ("seed-gcm", "mode-audit", "kisa-seed-128-gcm-ghash-aead-audit", "aead-empirical"),
    ("twofish-ctr", "mode-audit", "aes-finalist-twofish-128-ctr-audit", "block-empirical"),
    ("serpent-ctr", "mode-audit", "aes-finalist-serpent-128-ctr-audit", "block-empirical"),
    ("hkdf-sha3-512", "mode-audit", "rfc5869-hkdf-sha3-512-kdf-audit", "kdf-empirical"),
    ("pbkdf2-sha3-256", "mode-audit", "sp800132-pbkdf2-sha3-256-kdf-audit", "kdf-empirical"),
    ("pbkdf2-sha3-512", "mode-audit", "sp800132-pbkdf2-sha3-512-kdf-audit", "kdf-empirical"),
    ("hmac-blake2b", "forgery-audit", "rfc2104-hmac-blake2b-vs-native-mac-audit", "mac-empirical"),
    ("aes-256-gcm", "forgery-audit", "sp80038d-aes256-gcm-pq-ghash-audit", "aead-empirical"),
    ("aes-256-cbc", "mode-audit", "sp80038a-aes256-cbc-pq-padding-audit", "mode-empirical"),
    ("aes-256-ctr", "mode-audit", "sp80038a-aes256-ctr-pq-stream-audit", "mode-empirical"),
    ("kmac-xof128", "forgery-audit", "sp800185-kmacxof128-domain-sep-audit", "mac-empirical"),
    ("kmac-xof256", "forgery-audit", "sp800185-kmacxof256-pq-domain-sep-audit", "mac-empirical"),
    ("camellia-ocb", "forgery-audit", "rfc7253-camellia-ocb3-singlepass-audit", "aead-empirical"),
    ("aria-ocb", "forgery-audit", "rfc7253-aria-ocb3-singlepass-audit", "aead-empirical"),
    ("sm4-eax", "forgery-audit", "iso19772-sm4-eax-twopass-aead-audit", "aead-empirical"),
    ("idea-cbc", "mode-audit", "iso18033-idea-cbc-64bit-birthday-audit", "mode-empirical"),
    ("blowfish-ctr", "mode-audit", "sweet32-blowfish-ctr-64bit-audit", "mode-empirical"),
    ("hmac-blake2s", "forgery-audit", "rfc2104-hmac-blake2s-vs-native-mac-audit", "mac-empirical"),
    ("hkdf-blake2b", "mode-audit", "rfc5869-hkdf-blake2b-kdf-audit", "kdf-empirical"),
    ("hkdf-blake2s", "mode-audit", "rfc5869-hkdf-blake2s-kdf-audit", "kdf-empirical"),
    ("pbkdf2-blake2b", "mode-audit", "rfc8018-pbkdf2-blake2b-kdf-audit", "kdf-empirical"),
    ("pbkdf2-blake2s", "mode-audit", "rfc8018-pbkdf2-blake2s-kdf-audit", "kdf-empirical"),
    ("aes-192-gcm", "forgery-audit", "sp80038d-aes192-gcm-ghash-committing-audit", "aead-empirical"),
    ("aes-192-cbc", "mode-audit", "sp80038a-aes192-cbc-padding-oracle-audit", "mode-empirical"),
    ("aes-192-ctr", "mode-audit", "sp80038a-aes192-ctr-stream-reuse-audit", "mode-empirical"),
    ("aes-256-ccm", "forgery-audit", "sp80038c-aes256-ccm-cbc-mac-pq-audit", "aead-empirical"),
    ("aes-256-eax", "forgery-audit", "iso19772-aes256-eax-omac-ctr-pq-audit", "aead-empirical"),
    ("aes-256-ocb", "forgery-audit", "rfc7253-aes256-ocb3-singlepass-pq-audit", "aead-empirical"),
    ("aes-256-cmac", "forgery-audit", "sp80038b-aes256-cmac-omac1-pq-audit", "mac-empirical"),
    ("aes-256-xts", "mode-audit", "sp80038e-ieee1619-aes256-xts-storage-audit", "mode-empirical"),
    ("aes-256-siv", "forgery-audit", "rfc5297-aes-siv-512-nonce-misuse-pq-audit", "aead-empirical"),
    ("kuznyechik-ofb", "mode-audit", "gost-r3413-kuznyechik-ofb-stream-audit", "mode-empirical"),
    ("kuznyechik-cfb", "mode-audit", "gost-r3413-kuznyechik-cfb-stream-audit", "mode-empirical"),
    ("magma-cbc", "mode-audit", "gost-r3413-magma-64bit-cbc-sweet32-audit", "mode-empirical"),
    ("magma-ofb", "mode-audit", "gost-r3413-magma-64bit-ofb-stream-audit", "mode-empirical"),
    ("magma-cfb", "mode-audit", "gost-r3413-magma-64bit-cfb-stream-audit", "mode-empirical"),
    ("hmac-sha512-256", "forgery-audit", "fips180-4-hmac-sha512-256-length-ext-free-audit", "mac-empirical"),
    ("hkdf-sha512-256", "mode-audit", "rfc5869-hkdf-sha512-256-extract-expand-audit", "kdf-empirical"),
    ("pbkdf2-sha512-256", "mode-audit", "sp800132-pbkdf2-sha512-256-kdf-audit", "kdf-empirical"),
    ("serpent-gcm", "forgery-audit", "aes-finalist-serpent-gcm-ghash-aead-audit", "aead-empirical"),
    ("twofish-gcm", "forgery-audit", "aes-finalist-twofish-gcm-ghash-aead-audit", "aead-empirical"),
    ("sm4-kw", "forgery-audit", "rfc3394-sm4-key-wrap-aiv-integrity-audit", "mode-empirical"),
    ("hctr2", "mode-audit", "tosc2022-hctr2-accordion-polyval-xctr-audit", "mode-empirical"),
    ("aegis-128x2", "linear", "rfc10032-aegis128x2-2lane-simd-aead-audit", "aead-empirical"),
    ("ciminion", "algebraic", "ec2021-ciminion-toffoli-groebner-audit", "ao-algebraic"),
    ("neptune", "algebraic", "tosc2025-neptune-subspace-groebner-audit", "ao-algebraic"),
    ("schwaemm", "differential", "tosc2020-schwaemm256-128-sparkle384-aead-audit", "aead-empirical"),
    ("rocca", "forgery-audit", "tosc2022-rocca-6g-aead-key-recovery-audit", "aead-empirical"),
    ("aegis-128x4", "committing-audit", "rfc10032-aegis128x4-4lane-simd-aead-audit", "aead-empirical"),
    ("snow-vi", "linear", "tosc2021-snowvi-6g-vectorized-stream-audit", "stream-empirical"),
    ("hctr2-256", "mode-audit", "tosc2022-hctr2-aes256-accordion-sprp-audit", "mode-empirical"),
    ("sm4-gcm-siv", "aead-misuse-resistance", "rfc8452-sm4-gcm-siv-polyval-mrae-audit", "aead-empirical"),
    ("aes-gcm-siv-256", "aead-misuse-resistance", "rfc8452-aes256-gcm-siv-polyval-mrae-audit", "aead-empirical"),
    ("ascon-80pq", "differential-linear", "ascon-v12-80pq-160bit-pq-aead-audit", "aead-empirical"),
    ("qarma128", "differential", "tosc2017-qarma128-reflection-tweakable-audit", "tweakable-empirical"),
    ("romulus-m", "aead-misuse-resistance", "nist-lwc-romulus-m-skinny128-384plus-mrae-audit", "aead-empirical"),
    ("esch256", "hash-differential", "nist-lwc-esch256-sparkle384-sponge-audit", "hash-differential-empirical"),
    ("esch384", "hash-differential", "nist-lwc-esch384-sparkle512-sponge-audit", "hash-differential-empirical"),
    ("turboshake256", "hash-differential", "rfc9861-turboshake256-keccak12-xof-audit", "hash-differential-empirical"),
    ("colm", "aead-misuse-resistance", "caesar-colm0-elme-online-mrae-audit", "aead-empirical"),
    ("aez", "committing-audit", "ec2015-aezv5-4r-aes-feistel-rae-audit", "aead-empirical"),
    ("grendel", "algebraic", "eprint2021-grendel-legendre-zk-groebner-audit", "ao-algebraic"),
    ("scarf", "differential", "ec2023-scarf-10bit-cache-tweakable-audit", "tweakable-empirical"),
    ("bipbip", "differential-linear", "tches2023-bipbip-24bit-pac-tweakable-audit", "tweakable-empirical"),
    ("vistrutah", "impossible-differential", "tosc2025-vistrutah256-large-block-tbc-audit", "tweakable-empirical"),
    ("chilow", "cube", "ec2025-chilow32-quadratic-chi-tbc-audit", "tweakable-empirical"),
    ("chichi", "differential-linear", "ec2025-chichi64-quadratic-chi-prf-audit", "prf-empirical"),
    ("qarmav2-128", "impossible-differential", "tosc2023-qarmav2-128-reflection-tbc-audit", "tweakable-empirical"),
    ("poseidon2-babybear", "algebraic", "plonky3-poseidon2-babybear-t16-zk-cico-audit", "ao-algebraic"),
    ("isap-k-128a", "leakage-resilient", "nist-lwc-isap-k-128a-keccak400-aead-audit", "aead-empirical"),
    ("tinyjambu-256", "differential", "nist-lwc-tinyjambu256-nlfsr-p1280-aead-audit", "aead-empirical"),
    ("romulus-h", "hash-differential", "nist-lwc-romulus-h-skinny384-mdph-hash-audit", "hash-differential-empirical"),
        )
    ],
]


def _all_cipher_slugs() -> List[str]:
    """Return every cipher/permutation slug present in the YAML KB."""
    from .config import KB_DIR

    import yaml

    slugs = []
    for path in sorted((KB_DIR / "ciphers").glob("*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except Exception:
            continue
        slug = str((doc.get("cipher") or {}).get("slug") or "").strip()
        if slug:
            slugs.append(slug)
    return slugs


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
