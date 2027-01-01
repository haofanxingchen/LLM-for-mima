"""Zero-dependency MCP (Model Context Protocol) stdio JSON-RPC 2.0 server for SymAgent.

Enables Antigravity (or any MCP-compatible AI agent) to act as the core
cryptanalysis orchestrator over SymAgent's 350-cipher reference library (762 KATs),
attack-complexity frontier KB (685 attacks), 1,050 live paper reproductions,
All-1,050-Papers Knowledge Graph & 0-isolated Full Platform Graph, 20-SPN / 40-preset
CipherDAG formal solvers, 24-cipher Cross-Family Key-Recovery Stitcher (4-bit/8-bit SPN,
ARX, GFN + Linear-Hull FFT / DL + Joint CP-SAT optimizer), ZK/FHE F_p Algebraic Solver,
SymAgent-Eval-40 Ablation Suite, 17-Point Forensic KB Audit, DeepSeek V3/R1 cache/cost
telemetry, controlled full-text PDF library distillation, and 9 interactive labs (56/56 = 100%).

Launch with:
    symagent mcp
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import graph as graph_lib
from . import health, kb, living_memory, long_horizon
from .analysis import (
    aead_mode_security_lab,
    algebraic_slide_prover,
    algebraic_stream_ao,
    arx_dl_analyzer,
    cipher_ir,
    conditional_cube,
    connectivity_analyzer,
    empirical_verifier,
    fault_sidechannel,
    fpe_cryptanalysis_lab,
    hash_collision_engine,
    impossible_zc_analyzer,
    invariant_subspace_prover,
    kb_freshness_auditor,
    mitm_analyzer,
    model_exporter,
    neural_distinguisher,
    paper_repro_suite,
    quantum_analyzer,
    quantum_circuit_depth_lab,
    rebound_analyzer,
    sbox_analyzer,
    sidechannel_masking_fault_lab,
    key_wrap_xts_committing_lab,
    key_recovery_stitcher,
    zk_algebraic_solver,
    sponge_zk_cryptanalysis_lab,
    spn_ciphers,
    spn_hull,
    telecom_kdf_mode_lab,
    tweakey_analyzer,
    wide_trail,
)
from .analysis.registry import run_search
from .config import DB_PATH, load_config
from .db import init_db

PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "symagent_search_kb",
        "description": "Search SymAgent's symmetric cryptanalysis KB (350 verified ciphers, 1,050 unique papers, 1,116 SKILL.md playbooks, 685 attack complexity records, 245 standards, 56/56 implemented method cards, 175 code templates).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query (cipher name, attack type, paper topic, etc.)"},
                "kind": {"type": "string", "description": "Optional filter: all, cipher, paper, skill, attack", "default": "all"},
                "limit": {"type": "integer", "default": 8},
            },
            "required": ["query"],
        },
    },
    {
        "name": "symagent_cipher_frontier",
        "description": "Get the latest published best-known attack complexity frontier, paper provenance, security margin %, and attack table for a cipher (or summary for all 350 ciphers if cipher is omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Cipher slug (e.g., aes, sm4, present, ascon-aead128, aes-256-gcm, speck, warp). Omit to list all 350 ciphers."},
            },
        },
    },
    {
        "name": "symagent_verify_kat",
        "description": "Run live Known Answer Test (KAT) verification for a specific cipher or all 350 verified ciphers (762 KAT vectors).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional cipher slug to verify."},
            },
        },
    },
    {
        "name": "symagent_run_analysis",
        "description": "Execute a live cryptanalysis engine (CP-SAT/MILP/SMT trail search, division-property, impossible-differential, zero-correlation-linear, boomerang, differential-linear, key-recovery, or frontier analyzer).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string"},
                "method": {"type": "string", "default": "differential"},
                "rounds": {"type": "integer", "default": 4},
                "timeout": {"type": "number", "default": 15.0},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_reproduce_paper",
        "description": "Run any of SymAgent's 1,050 live-verifiable paper reproductions by paper slug or skill name, or list available reproductions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paper": {"type": "string", "description": "Paper slug or skill name. Omit to return reproduction stats and sample list."},
            },
        },
    },
    {
        "name": "symagent_export_model",
        "description": "Compile any of 28 CipherDAG presets (all 20 unified SPN ciphers incl. PRIDE & Joltik-BC + speck32/simon32/simeck32/alzette/tea/xtea/lblock-feistel/twine-feistel) into DIMACS CNF, SMT-LIB2 (QF_BV), CPLEX LP, and MiniZinc with live PySAT & Z3 verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset": {"type": "string", "default": "present", "description": "CipherDAG preset slug."},
                "rounds": {"type": "integer", "default": 2},
                "verify_live": {"type": "boolean", "default": True},
                "include_content": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_paper_graph",
        "description": "Query SymAgent's All-690-Papers Knowledge Graph (stats, analytics, or subgraph filtered by cipher, method, or paper slug).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional cipher slug to list connected papers and methods."},
                "method": {"type": "string", "description": "Optional analysis method slug to filter connected papers."},
                "paper": {"type": "string", "description": "Optional paper slug to inspect its full graph neighborhood and lineage."},
                "limit": {"type": "integer", "default": 25},
            },
        },
    },
    {
        "name": "symagent_spn_suite",
        "description": "Inspect supported unified SPN ciphers (20 ciphers incl. PRIDE & Joltik-BC) or run advanced CP-SAT cryptanalysis (differential, linear, integral, impossible-differential, zero-correlation-linear, boomerang, differential-linear, key-recovery).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "SPN cipher slug (omit to list all 20 unified SPN ciphers and block sizes)."},
                "method": {"type": "string", "default": "differential"},
                "rounds": {"type": "integer", "default": 2},
                "timeout": {"type": "number", "default": 15.0},
            },
        },
    },
    {
        "name": "symagent_mission_start",
        "description": "Start a persistent long-horizon autonomous cryptanalysis exploration mission that iteratively tests probes until a verified discovery is found or budget finishes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal": {"type": "string", "description": "Research objective"},
                "cipher": {"type": "string", "description": "Target cipher slug"},
                "direction": {"type": "string", "default": "auto", "description": "auto, differential, linear, differential-linear, integral, cube, algebraic"},
                "max_iterations": {"type": "integer", "default": 20},
                "stop_on_discovery": {"type": "boolean", "default": True},
                "background": {"type": "boolean", "default": False, "description": "If true, run in background daemon thread and return immediately."},
                "initial_steps": {"type": "integer", "default": 3, "description": "Steps to execute synchronously when background=false."},
            },
            "required": ["goal", "cipher"],
        },
    },
    {
        "name": "symagent_mission_step",
        "description": "Advance an existing long-horizon exploration mission by N autonomous iterations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mission_id": {"type": "integer"},
                "steps": {"type": "integer", "default": 5},
            },
            "required": ["mission_id"],
        },
    },
    {
        "name": "symagent_mission_status",
        "description": "Inspect status, attempts, and discoveries of a specific mission (or list all missions if mission_id is omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mission_id": {"type": "integer"},
            },
        },
    },
    {
        "name": "symagent_mission_stop",
        "description": "Cleanly stop a running long-horizon autonomous exploration mission.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mission_id": {"type": "integer"},
            },
            "required": ["mission_id"],
        },
    },
    {
        "name": "symagent_living_memory",
        "description": "Read or append to SymAgent's bounded living memory (PRIMITIVES, SYMBOLIC_CARDS, GRAVEYARD, ASSUMPTIONS).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["read", "append"], "default": "read"},
                "section": {"type": "string", "default": "SYMBOLIC_CARDS"},
                "entry": {"type": "string"},
            },
        },
    },
    {
        "name": "symagent_spn_hull",
        "description": "Estimate multi-trail differential or linear hull clustering gain for any of the 20 unified SPN ciphers using CP-SAT solution blocking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "default": "present", "description": "Unified SPN cipher slug (e.g., present, gift, skinny, princev2, klein, qarmav2)."},
                "rounds": {"type": "integer", "default": 2},
                "linear": {"type": "boolean", "default": False, "description": "If true, compute linear hull ELP instead of differential hull."},
                "max_trails": {"type": "integer", "default": 12},
                "timeout": {"type": "number", "default": 20.0},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_rebound_analyze",
        "description": "Run automated Rebound / Super-Sbox inbound DoF + outbound probability analysis and solve a concrete verified 2-round inbound pair for any of the 20 unified SPN ciphers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "default": "skinny"},
                "inbound_rounds": {"type": "integer", "default": 2},
                "outbound_forward": {"type": "integer", "default": 2},
                "outbound_backward": {"type": "integer", "default": 2},
                "seed": {"type": "integer", "default": 42},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_mitm_analyze",
        "description": "Run automated Meet-in-the-Middle (MitM) bidirectional matching, key-split, and time/memory complexity analysis on any of the 28 CipherDAG presets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset": {"type": "string", "default": "present"},
                "rounds": {"type": "integer", "default": 3},
                "key_bits": {"type": "integer", "default": 128},
                "timeout": {"type": "number", "default": 15.0},
            },
            "required": ["preset"],
        },
    },
    {
        "name": "symagent_empirical_verify",
        "description": "Run deterministic fresh-key Monte Carlo verification for differential, differential-linear, or boomerang quartet distinguishers with z-score and 95% Wilson CI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "default": "present"},
                "mode": {"type": "string", "enum": ["diff", "dl", "boomerang"], "default": "diff"},
                "rounds": {"type": "integer", "default": 2},
                "input_diff": {"type": "string", "default": "0x000000000000000f", "description": "Hex integer input difference / alpha."},
                "output_diff": {"type": "string", "default": "0x0000000000000001", "description": "Hex integer output difference / mask / delta."},
                "samples": {"type": "integer", "default": 4096},
                "seed": {"type": "integer", "default": 42},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_audit_8bit_sboxes",
        "description": "Audit all 24 built-in real-world 8-bit S-boxes (AES, SM4, ARIA, Kuznyechik, Whirlpool, Streebog, SNOW 3G, ZUC, CLEFIA, SKINNY-8, KHAZAD, Skipjack, Monolith-8, RC2-Pi, MD2-Pi, Anubis, SAFER-EXP, Tip5, etc.) via FWHT + Mobius ANF, or profile one specific S-box.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Optional single 8-bit S-box key (e.g., aes, sm4, anubis, safer_exp, tip5, khazad). Omit to audit all 24."},
            },
        },
    },
    {
        "name": "symagent_dag_prove",
        "description": "Formally prove impossible differential or zero-correlation linear approximations via CP-SAT UNSAT on any of the 28 CipherDAG presets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset": {"type": "string", "default": "present"},
                "mode": {"type": "string", "enum": ["impossible", "zero-correlation"], "default": "impossible"},
                "rounds": {"type": "integer", "default": 2},
                "input_value": {"type": "string", "default": "0x1", "description": "Hex integer for first input state word."},
                "output_value": {"type": "string", "default": "0x1", "description": "Hex integer for first output state word."},
                "timeout": {"type": "number", "default": 15.0},
            },
            "required": ["preset"],
        },
    },
    {
        "name": "symagent_wide_trail",
        "description": "Compute exact DBN/LBN, verify GF(2^m) all-submatrix MDS invertibility, and prove multi-round Wide-Trail minimum active S-boxes via CP-SAT for any of 12 built-in diffusion layers (aes, anubis, led, klein, midori, prince, skinny, photon, groestl, whirlpool, khazad, aria), or audit all 12.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string", "description": "Optional diffusion layer slug (e.g., aes, anubis, led, photon, groestl, whirlpool, aria). Omit to audit all 12."},
                "rounds": {"type": "integer", "default": 4},
                "timeout": {"type": "number", "default": 10.0},
            },
        },
    },
    {
        "name": "symagent_conditional_cube",
        "description": "Run live Conditional Cube attacks on reduced-round Ascon (3r/4r diagonal degree collapse) or Trivium (reduced-round cube superpoly + BLR linearity verification).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "enum": ["ascon", "trivium"], "default": "ascon"},
                "rounds": {"type": "integer", "default": 3},
                "cube_dim": {"type": "integer", "default": 4},
                "seed": {"type": "integer", "default": 42},
            },
        },
    },
    {
        "name": "symagent_fault_sidechannel",
        "description": "Execute live physical cryptanalysis on AES-128: Piret-Quisquater Round-9 MixColumns DFA (full 128-bit master key recovery), noisy Hamming-Weight CPA (16/16 key bytes), CHES 2018 SIFA SEI recovery, or the full physical suite.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["suite", "dfa", "cpa", "sifa"], "default": "suite"},
                "num_traces": {"type": "integer", "default": 120},
                "noise_sigma": {"type": "number", "default": 1.2},
                "seed": {"type": "integer", "default": 42},
            },
        },
    },
    {
        "name": "symagent_quantum_eval",
        "description": "Evaluate concrete post-quantum security: Grover+NIST MAXDEPTH (2^40/2^64/2^96) T-gate & DW-cost across 13 symmetric primitives, BHT vs CNS quantum collision tradeoffs, Simon & Grover-meets-Simon Q2 attacks, or full portfolio audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["portfolio", "grover", "collision", "simon"], "default": "portfolio"},
                "cipher": {"type": "string", "default": "aes-128", "description": "Grover profile slug (e.g., aes-128, aes-256, sm4, chacha20, ascon-128, saturnin-256, sha256, sha3-256)."},
                "digest_bits": {"type": "integer", "default": 256},
                "construction": {"type": "string", "enum": ["even-mansour", "fx", "feistel-3r", "cbc-mac"], "default": "even-mansour"},
            },
        },
    },
    {
        "name": "symagent_hash_collision",
        "description": "Execute live hash cryptanalysis: MD4 signed-bit modular differential + multi-step message modification, SHA-256 Biham-Chen neutral-bit detection, Kelsey-Schneier expandable-message second-preimage, Kelsey-Kohno 16-leaf diamond herding, or full suite.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["suite", "md4_multistep", "sha256_neutral", "expandable_preimage", "diamond_herding"], "default": "suite"},
                "seed": {"type": "integer", "default": 42},
            },
        },
    },
    {
        "name": "symagent_neural_distinguisher",
        "description": "Train and verify a pure-Python Gohr (CRYPTO 2019) neural differential distinguisher on SPECK32/64 or SIMON32/64 with strict fresh-key held-out testing, high-round negative control, and live Bayesian LLR last-round key recovery.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "enum": ["speck32", "simon32"], "default": "speck32"},
                "rounds": {"type": "integer", "default": 5},
                "train_samples": {"type": "integer", "default": 1200},
                "test_samples": {"type": "integer", "default": 800},
                "seed": {"type": "integer", "default": 42},
            },
        },
    },
    {
        "name": "symagent_algebraic_ao",
        "description": "Run Courtois-Meier Boolean Algebraic Immunity & live LFSR linearized state recovery, or Arithmetization-Oriented (AO/ZK) CICO univariate Cantor-Zassenhaus root finding & 7-primitive FreeLunch/Macaulay/Graeffe security matrix.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["courtois_meier", "ao_cico", "both"], "default": "both"},
                "lfsr_len": {"type": "integer", "default": 16},
                "seed": {"type": "integer", "default": 42},
            },
        },
    },
    {
        "name": "symagent_tweakey_analyze",
        "description": "Prove exact CP-SAT minimum active S-boxes comparing Single-Key (SK) vs Related-Tweakey (TK1/TK2/TK3) for any of 9 tweakable block ciphers (deoxys, skinny, joltik, kiasu, mantis, qarma64, qarmav2, craft, forkskinny), or audit all 9.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional tweakable cipher slug (deoxys/skinny/joltik/kiasu/mantis/qarma64/qarmav2/craft/forkskinny). Omit to audit all 9."},
                "rounds": {"type": "integer", "default": 5},
                "timeout": {"type": "number", "default": 10.0},
            },
        },
    },
    {
        "name": "symagent_arx_dl",
        "description": "Run exact O(n) Lipmaa-Moriai XDP+ & Wallen LAC+ modular-addition verification, fresh-key ARX Differential-Linear full-state bit-correlation sweep (speck32/simon32/simeck32/alzette/tea/xtea/chaskey/chacha20), and 5-round bijective Feistel miss-in-the-middle proof.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional ARX cipher slug. Omit to run the complete 8-cipher ARX-DL + Lipmaa-Moriai/Wallen + Feistel MITM audit."},
                "rounds": {"type": "integer", "default": 0},
                "samples": {"type": "integer", "default": 2048},
                "seed": {"type": "integer", "default": 42},
            },
        },
    },
    {
        "name": "symagent_connectivity_audit",
        "description": "Compute exact BCT (EUROCRYPT 2018), FBCT (ToSC 2020), and DLCT (EUROCRYPT 2019) middle-round switching tables across all 54 real cipher S-boxes (30x 4-bit + 24x 8-bit) using fast bucket/FWHT reductions, with optional bit-based division property SPN integral proofs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bits": {"type": "string", "enum": ["4", "8", "all"], "default": "all"},
                "cipher": {"type": "string", "description": "Optional cipher/S-box substring filter (e.g. 'aes', 'mibs', 'sm4')."},
                "include_division": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_impossible_zc",
        "description": "Prove exact truncated Impossible-Differential (ID) and Zero-Correlation Linear (ZC) bounds across 14 SPN & GFN ciphers (AES/LED/Anubis/Joltik/SKINNY/MIDORI/CRAFT/QARMA64 via CP-SAT INFEASIBLE + Feistel/CLEFIA/LBlock/TWINE/Lilliput/WARP via 5-symbol U-Method).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Optional cipher slug. Omit to prove all 14 SPN/GFN ciphers."},
                "rounds": {"type": "integer", "default": 0},
                "mode": {"type": "string", "enum": ["impossible", "zc"], "default": "impossible"},
            },
        },
    },
    {
        "name": "symagent_invariant_audit",
        "description": "Run SymAgent's automated Nonlinear Invariant, Invariant Subspace & Subspace Trail Prover: exhaustive 32x4-bit S-box affine coset & quadratic invariant classifier, live full-16-round MIDORI-64 Todo-Leander-Sasaki quadratic nonlinear invariant (2^64 weak keys), live full-48-round PRINTcipher-48 CP-SAT codim-30 invariant subspace, and live AES-128 Grassi subspace trail prover.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "sbox4", "midori", "printcipher", "aes"], "default": "all"},
                "samples": {"type": "integer", "default": 500},
            },
        },
    },
    {
        "name": "symagent_slide_rx_audit",
        "description": "Run SymAgent's automated Slide Attack (64r periodic & alternating Feistel), Related-Key/Equivalent-Key/Reflection Symmetry (TEA 4x equiv, DES comp/weak/semi-weak, PRINCE alpha-reflection), Higher-Order BCD Algebraic Degree (56 S-boxes + PRESENT 2r zero-sum), and Exact Rotational-XOR (RX) Differential Prover (18/18 Daum, 4096/4096 RXDP DP, live SPECK32 RX distinguisher).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "slide", "symmetry", "bcd", "rx"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_mode_security_lab",
        "description": "Run SymAgent's live 6-in-1 Mode-of-Operation, AEAD & Hash Security/Forgery Lab: Vaudenay CBC Padding Oracle (AES & SM4) vs Encrypt-then-MAC, Joux AES-GCM Nonce-Reuse GF(2^128) Forbidden Attack vs AES-GCM-SIV, Raw CBC-MAC 2-query splice forgery vs ECBC-MAC/CMAC, CRYPTO 2019 OCB2 1-query forgery vs OCB1/OCB3, CTR/OFB two-time-pad & malleability vs SP 800-232 Ascon-AEAD128/XAES-256-GCM, and keyless SHA-256 Length-Extension vs SHA-512/256/SHA3/Ascon-Hash256/BLAKE3-Keyed/HMAC.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "cbc_padding", "gcm_forbidden", "cbcmac_splice", "ocb2_forgery", "ctr_malleability", "length_extension"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_kb_freshness_audit",
        "description": "Run SymAgent's 17-point deep forensic KB Truth, Consistency & Freshness Auditor across all ciphers (canonical families), standards (unique current titles), papers (real authors, 100% rich abstracts, real conference/journal venues, cross-domain RFC/DOI/ePrint dedup & semantic ePrint-vs-Journal guard), 3-way paper/SKILL.md/receipt sync, BibTeX & KG sync integrity, 56/56 method cards completeness & 0-isolated Full Platform Graph, attack provenance & round/year hygiene, local code templates, capabilities coverage, and 2024-2026 frontier recency.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "symagent_fpe_cryptanalysis_lab",
        "description": "Run SymAgent's 4-in-1 FPE & Small-Domain Cryptanalysis Lab: Durak-Vaudenay (CRYPTO 2017) FF3 split-tweak 2-round slide equivalence vs NIST SP 800-38G Rev.1 AES-FF1, Bellare-Hoang-Tessaro (CCS 2016) small-domain Feistel distinguisher vs N>=10^6 policy, Cycle-Walking (SAC 2009) & Swap-or-Not (CRYPTO 2012) bijection/uniformity audit, and AES-FF1 multi-radix compliance verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "ff3_slide_vs_ff1", "small_domain_feistel", "swap_or_not_cycle_walk", "ff1_sp80038gr1_audit"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_sponge_zk_lab",
        "description": "Run SymAgent's 4-in-1 Sponge, Permutation & ZK/AO Hash Cryptanalysis Lab: 15-mode domain separation (SP 800-232 / SP 800-185 / FIPS 202 / RFC 9861 / BLAKE3) & TupleHash vs naive concat collision, chi-layer linear structure & 3-round Ascon-p[3] 320/320 zero-sum cube vs 12r control, ASIACRYPT 2025 characteristic-p integral theorem + 7-primitive ZK/AO matrix (Poseidon2/Rescue-XLIX/Anemoi/Griffin/Arion/Tip5/Monolith), and 12-standard classical/quantum sponge bounds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "sponge_domain_separation", "chi_cube_and_linear_structure", "char_p_integral_zk_matrix", "sponge_generic_quantum_bounds"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_telecom_kdf_lab",
        "description": "Run SymAgent's 4-in-1 3GPP Telecom Integrity, KDF/HMAC Equivalence & Legacy/Wide-Block Mode Lab: 3GPP KASUMI-f9/128-UIA2/128-EIA3 official vectors & fixed-IV XOR forgery vs Ascon-Prf/PrfShort, Kohl (1989) PCBC 2-block swap cancellation / AES-IGE / RFC 3962 & SM4 CBC-CTS / Sweet32 64-vs-128-vs-256-bit birthday matrix, RFC 2104 6-HMAC super-long-key equivalence vs KMAC128 + 6-KDF domain separation, and Yarrkov XXTEA cycle collapse + Rijndael-256/Threefish-1024 wide-block audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "telecom_mac_trilogy", "legacy_mode_flaws", "hmac_kdf_equivalence", "wide_block_and_xxtea"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_quantum_circuit_lab",
        "description": "Run SymAgent's 4-in-1 Quantum Circuit Depth, Simon Q2 Period Recovery, Cross-Family SAC Avalanche & GOST/SM4/BLAKE2 Mode Lab: 16-cipher NIST PQ Level 1/3/5 Grover T-depth & MAXDEPTH penalties, live F_2 Gaussian-elimination Simon Q2 period recovery (Even-Mansour, 3r Feistel, CBC-MAC), 13-family Strict Avalanche Criterion (64b..1024b), and GOST R 34.13-2015 §A.1.6 Kuznyechik-CMAC / SM4-SIV vs SM4-OCB3 / SEED-GCM / HMAC-BLAKE2b audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "grover_tdepth_nist_matrix", "simon_q2_period_recovery", "cross_family_avalanche_sac", "gost_sm4_blake2_mode_audit"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_masking_fault_lab",
        "description": "Run SymAgent's 4-in-1 Hardware Side-Channel Masking, S-Box Multiplicative Complexity & Fault Countermeasure Lab: exhaustive 1st-order DOM-indep & 2nd-order ISW (3-share) Boolean AND probing proofs + unregistered glitch leakage, 16-cipher S-box AND-count/AND-depth & masking randomness matrix, dual-rail redundancy DFA blocking vs CHES 2018 SIFA bypass, and Wave-14 PQ AES-256 / KMACXOF / OCB3 / EAX / BLAKE2 parity audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "boolean_isw_dom_probing_prover", "sbox_multiplicative_complexity_matrix", "fault_countermeasure_dfa_vs_sifa", "wave14_finalist_pq256_parity"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_committing_xts_kw_lab",
        "description": "Run SymAgent's 4-in-1 Committing AEAD ('Invisible Salamanders'), XTS Disk Encryption & RFC 3394 Key-Wrap Lab: live GF(2^128) multi-key collision against real PyCryptodome AES-GCM vs CTX-GCM & NIST SP 800-232 Ascon-AEAD128, IEEE 1619 XTS-AES-256 silent block-splicing vs AES-256-GCM/SIV, RFC 3394 64-bit AIV tamper detection (100/100 caught on AES-256-KW & SM4-KW), and Wave-15 350-cipher parity audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "aead_invisible_salamanders_committing_lab", "xts_malleability_and_tweak_isolation_lab", "rfc3394_key_wrap_integrity_lab", "wave15_350cipher_pq_gost_parity"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_key_recovery_stitcher",
        "description": "Run SymAgent's 24-cipher End-to-End Automated Key-Recovery Stitching & Joint CP-SAT Optimizer: covers 12×4-bit SPN, 4×8-bit SPN (AES/SM4/Camellia/ARIA), 4×ARX (SPECK/SIMON/LEA/CHAM), and 4×GFN (LBlock/TWINE/WARP/CLEFIA) across differential, linear_hull (Matsui-FFT), and differential_linear modes with hard D<2^n and T<2^k boundary gates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "spn_matrix", "diffusion_comparison", "boundary_gate", "tweakable_stitch", "cross_family", "linear_dl_modes", "joint_cpsat"], "default": "all"},
                "cipher": {"type": "string", "description": "Optional single cipher slug among 24 supported ciphers (e.g. present, gift, aes, sm4, speck, simon, twine, warp, clefia)"},
                "attack_mode": {"type": "string", "enum": ["differential", "linear_hull", "differential_linear"], "default": "differential"},
                "dist_rounds": {"type": "integer"},
                "r_in": {"type": "integer", "default": 1},
                "r_out": {"type": "integer", "default": 1},
            },
        },
    },
    {
        "name": "symagent_zk_algebraic_solver",
        "description": "Run SymAgent's 4-in-1 ZK/FHE Prime-Field (F_p) Algebraic Degree, CICO & Gröbner-Basis Complexity Solver: exact F_257 Newton interpolation degree tracking, exact Hilbert-series Macaulay regularity degree d_reg & F4/F5/FreeLunch complexity across 8 AO/ZK primitives, and live small-field gcd(f(x), x^p-x) CICO-1 root solving on MiMC, Poseidon2, and Anemoi.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["all", "interpolation", "groebner", "live_cico", "security_matrix"], "default": "all"},
            },
        },
    },
    {
        "name": "symagent_eval_ablation_suite",
        "description": "Run SymAgent-Eval-40: reproducible 40-task, 8-category symmetric cryptanalysis agent ablation benchmark comparing Config A (ungrounded baseline), Config B (KB-only retrieval), and Config C (Full SymAgent: KB + formal solvers + claim contract + independent verifier).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "record_db": {"type": "boolean", "default": False},
                "export_paths": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_library_distill",
        "description": "Distill page-cited *pending* theorem & attack-complexity knowledge cards from an archived PDF/TXT paper in SymAgent's controlled library (uses DeepSeek fast model when configured, offline heuristic fallback otherwise; never auto-approves).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paper": {"type": "string", "description": "Library paper_id prefix, paper_slug, or title substring"},
                "use_llm": {"type": "boolean", "default": True},
                "max_pages": {"type": "integer", "default": 12},
            },
            "required": ["paper"],
        },
    },
    {
        "name": "symagent_usage_stats",
        "description": "Return LLM token usage, DeepSeek KV prefix-cache hit rate %, reasoning tokens, estimated USD cost, and cache savings summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "since": {"type": "string", "description": "Optional ISO date filter (e.g. 2026-12-01)"},
            },
        },
    },
    {
        "name": "symagent_audit_custom_cipher",
        "description": "Zero-code Custom SPN Cipher Designer & Automated Security Auditor: takes a YAML/JSON spec (or template name: present_custom_sbox, gift64_variant, mini32_toy_spn) and runs S-box DDT/LAT/BCT/FBCT/ANF audit, concrete SAC avalanche curve, CipherDAG Mermaid, CP-SAT differential & linear trails, key-recovery stitching with SVG/LaTeX TikZ diagram, and SMT-LIB2/DIMACS CNF export.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "string", "description": "YAML/JSON cipher spec text or template name (present_custom_sbox / gift64_variant / mini32_toy_spn)"},
                "dist_rounds": {"type": "integer", "default": 3},
                "r_in": {"type": "integer", "default": 1},
                "r_out": {"type": "integer", "default": 1},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "symagent_library_extract_attacks",
        "description": "Extract structured *unverified* attack-record candidates with page numbers from an archived library PDF/TXT paper and diff them against existing KB best attack rounds (flagging potential new records or duplicates).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paper_id": {"type": "string", "description": "Library paper_id prefix or paper_slug"},
                "mode": {"type": "string", "enum": ["auto", "llm", "heuristic"], "default": "auto"},
                "apply": {"type": "boolean", "default": False},
            },
            "required": ["paper_id"],
        },
    },
    {
        "name": "symagent_assess_research_value",
        "description": "Autonomous Research Prior-Art & Feasibility Gate: check whether a proposed cryptanalysis direction/attack has already been done (local 380-cipher/832-attack/1,050-paper KB + live online IACR ePrint/OpenAlex/Crossref/arXiv/DBLP + internal experiments/GRAVEYARD) and whether it is meaningful to pursue (5-axis 0-100 score, GO/PIVOT/BASELINE_ONLY/STOP verdict, and concrete pivot suggestions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "goal": {"type": "string", "description": "Research goal/idea in Chinese or English"},
                "cipher": {"type": "string", "description": "Optional cipher slug"},
                "method": {"type": "string", "description": "Optional attack method"},
                "target_rounds": {"type": "integer", "description": "Optional target round count"},
                "attack_model": {"type": "string", "description": "Optional attack model"},
                "online": {"type": "boolean", "default": True},
                "since": {"type": "string", "default": "2018-01-01"},
                "auto_ingest_drafts": {"type": "boolean", "default": False},
            },
            "required": ["goal"],
        },
    },
    {
        "name": "symagent_search_online_literature",
        "description": "Live multi-source academic literature search across IACR ePrint, OpenAlex, Crossref, arXiv, and DBLP with automatic round extraction, local 1,050-paper KB deduplication, and optional draft capture to kb/literature/inbox.yaml.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "cipher": {"type": "string"},
                "method": {"type": "string"},
                "since": {"type": "string", "default": "2020-01-01"},
                "limit_per_source": {"type": "integer", "default": 5},
                "auto_ingest_drafts": {"type": "boolean", "default": False},
            },
            "required": ["query"],
        },
    },
    {
        "name": "symagent_run_autonomous_research_team",
        "description": "AI Chief Research Director: propose ONLY a research topic and let the AI autonomously run prior-art lookup, dynamically spawn 3-6 specialist researchers (including clean_room verifier), assign tasks in parallel DAG waves, review deliverables, dynamically spawn follow-up specialists if gaps/pivots arise, and synthesize a verified research report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic": {"type": "string", "description": "Single research topic proposed by the user"},
                "mode": {"type": "string", "enum": ["auto", "local", "llm"], "default": "auto"},
                "online_prior_art": {"type": "boolean", "default": True},
                "max_researchers": {"type": "integer", "default": 5},
                "parallel": {"type": "boolean", "default": True},
            },
            "required": ["topic"],
        },
    },
    {
        "name": "symagent_recommend_research_topics",
        "description": "Autonomously mine the 380-cipher / 832-attack KB to recommend today's highest-value, unexplored, platform-executable cryptanalysis research topics (excluding deprecated/full-broken ciphers).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "family": {"type": "string", "description": "Optional family filter (block, aead, hash, stream, permutation, mode)"},
                "limit": {"type": "integer", "default": 8},
            },
        },
    },
    {
        "name": "symagent_watchlist_check",
        "description": "Manage or scan SymAgent's automated anti-scoop research watchlist across IACR ePrint, OpenAlex, Crossref, arXiv, and DBLP to alert on new papers not yet in the 1,050-paper KB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["check", "list", "add", "remove", "schedule"], "default": "check"},
                "topic": {"type": "string", "description": "Topic to watch (when action='add')"},
                "watch_id": {"type": "integer", "description": "Optional watch_id for check or remove"},
                "online": {"type": "boolean", "default": True},
                "auto_ingest_drafts": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_draft_research_paper",
        "description": "Turn any AI Research Director run into an Overleaf-ready LaTeX manuscript (`zh_thesis`, `iacr_lncs`, or `ieee_trans`), 1-to-1 grounded `references.bib`, TikZ figures, and standalone offline `reproduce.py` verification script.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {"type": "integer", "description": "AI Director run ID"},
                "style": {"type": "string", "enum": ["zh_thesis", "iacr_lncs", "ieee_trans"], "default": "zh_thesis"},
                "author": {"type": "string", "default": "SymAgent Autonomous Research Team"},
                "title": {"type": "string"},
            },
            "required": ["run_id"],
        },
    },
    {
        "name": "symagent_autopipeline",
        "description": "Run SymAgent's fully unattended end-to-end research pipeline: auto-select top unexplored topics (or explicit topics) -> register in anti-scoop watchlist -> run parallel AI Director teams -> export reproducible ZIP bundles (with reproduce.py) & Overleaf LaTeX paper ZIPs + SUMMARY.md.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "topics": {"type": "array", "items": {"type": "string"}},
                "top_n": {"type": "integer", "default": 1},
                "family": {"type": "string"},
                "mode": {"type": "string", "enum": ["auto", "local", "llm"], "default": "local"},
                "online_prior_art": {"type": "boolean", "default": False},
                "paper_style": {"type": "string", "enum": ["zh_thesis", "iacr_lncs", "ieee_trans"], "default": "zh_thesis"},
                "register_watchlist": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "symagent_kb_sync",
        "description": "One-command full SymAgent KB synchronization: re-ingest all YAML sources into SQLite, rebuild FTS5, refresh BibTeX and paper knowledge graph, and verify 0 validation errors + 17/17 forensic KB audit + 2024+ coverage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "export_artifacts": {"type": "boolean", "default": True},
                "fix_fts": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "symagent_inbox_triage",
        "description": "AI-curate pending online literature drafts in kb/literature/inbox.yaml: score symmetric cryptanalysis relevance (0-100), detect duplicates against the 1,050-paper KB, infer canonical taxonomy, or batch-dismiss noise / approve recommended drafts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["triage", "dismiss_noise", "approve_recommended"], "default": "triage"},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "symagent_lit_review",
        "description": "Generate an automated multi-paper related-work literature survey, Overleaf-ready LaTeX booktabs SOTA attack table, unexplored gap radar, and 1-to-1 grounded BibTeX from the verified SymAgent KB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ciphers": {"type": "string", "description": "Comma-separated cipher slugs (e.g. 'ascon,ascon-aead128,ascon-80pq')"},
                "family": {"type": "string"},
                "method": {"type": "string"},
                "query": {"type": "string"},
                "since_year": {"type": "integer"},
                "limit_papers": {"type": "integer", "default": 35},
            },
        },
    },
    {
        "name": "symagent_project_workspace",
        "description": "Manage persistent SymAgent Research Projects (list, create, get, attach director runs / ciphers / watchlists / papers / notes, update notes, and track 5-stage readiness).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "create", "get", "attach", "update_notes"], "default": "list"},
                "project_id": {"type": "integer"},
                "title": {"type": "string"},
                "description": {"type": "string"},
                "target_ciphers": {"type": "string"},
                "kind": {"type": "string"},
                "item_ref": {"type": "string"},
                "notes_md": {"type": "string"},
            },
        },
    },
    {
        "name": "symagent_kb_gap_hunter",
        "description": "Scan SymAgent KB readiness, 2020+ thin-coverage ciphers, high-value unexplored symmetric cryptanalysis topics, explorer cache status, and live alerts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 10},
                "include_notifications": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "symagent_budget_and_scorecard",
        "description": "Retrieve SymAgent live KB readiness scorecard (with Overleaf LaTeX booktabs table), DeepSeek/LLM spend cap guardrail status, and pre-flight cost estimate for autonomous research runs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "researchers": {"type": "integer", "default": 5},
                "model": {"type": "string", "default": "deepseek-chat"},
                "include_latex": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "symagent_cipher_dossier",
        "description": "Generate a comprehensive one-click deterministic cryptographic security dossier for any cipher slug (live KATs, standards, SOTA frontier, live SPN/S-box/CipherDAG/KR/Quantum solvers, gap radar, Markdown, Overleaf LaTeX & grounded BibTeX).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Cipher slug, e.g. 'present', 'aes', 'ascon', 'spook', 'scarf'"},
                "run_solvers": {"type": "boolean", "default": True},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_security_heatmap",
        "description": "Compute the live Cipher Family x Canonical Attack Method security coverage & margin heatmap across all verified SymAgent ciphers and SOTA attacks, with zero-coverage research hotspots and optional CSV / Overleaf LaTeX booktabs table.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_latex": {"type": "boolean", "default": False},
                "include_csv": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_cipher_playground",
        "description": "Live-execute any of SymAgent's 380 implemented symmetric ciphers/hashes with auto-seeded official KAT defaults or custom hex inputs, verify encryption/decryption round-trip, and run single-bit or multi-bit Strict Avalanche Criterion (SAC 50%) bit-flip diffusion analysis.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Cipher slug, e.g. 'aes', 'present', 'ascon-aead128', 'sm4', 'sha3', 'chilow'"},
                "key_hex": {"type": "string"},
                "iv_hex": {"type": "string"},
                "plaintext_hex": {"type": "string"},
                "variant": {"type": "string"},
                "counter": {"type": "integer"},
                "flip_target": {"type": "string", "enum": ["plaintext", "key", "iv"], "default": "plaintext"},
                "flip_bit": {"type": "integer", "default": 0},
                "sweep_bits": {"type": "integer", "default": 0},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_portfolio_audit",
        "description": "Audit a curated standards portfolio (nist-lwc-finalists, china-gm, zk-stark-hashes, pqc-256bit, low-latency-tbc, aead-standards, 5g-telecom, caesar-finalists) or custom cipher list: live KAT verification, SOTA margins, post-quantum readiness, and optional CSV / Overleaf LaTeX booktabs table.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "portfolio": {"type": "string", "default": "nist-lwc-finalists"},
                "ciphers": {"type": "string", "description": "Optional comma-separated custom cipher slugs"},
                "run_kats": {"type": "boolean", "default": True},
                "include_latex": {"type": "boolean", "default": False},
                "include_csv": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "symagent_smart_pick",
        "description": "Machine-callable structured cipher picker, Chinese/standard alias resolver, and deprecated-cipher migration advisor over all 380 ciphers in SQLite `cipher_action_index`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resolve": {"type": "string", "description": "Optional cipher slug, Chinese alias, or standard ID (e.g. '国密SM4', 'FIPS 197', 'Triple-DES') to fetch its manifest & migration advice"},
                "status": {"type": "string", "enum": ["common", "hot", "deprecated", "legacy", "academic"]},
                "family": {"type": "string"},
                "solver": {"type": "string"},
                "min_key_bits": {"type": "integer"},
                "pq_ready": {"type": "boolean", "default": False},
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "symagent_auto_analyze",
        "description": "Universal one-click automated cipher analyzer: resolves any cipher slug, Chinese alias, or standard ID, runs live KAT + SAC 50% avalanche + all applicable formal/component solvers + deprecated migration advisor, and returns structured JSON + Chinese executive Markdown.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cipher": {"type": "string", "description": "Cipher slug, Chinese alias, or standard ID"},
                "depth": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "standard"},
            },
            "required": ["cipher"],
        },
    },
    {
        "name": "symagent_daily_briefing",
        "description": "Generate SymAgent's automated daily research & compliance briefing (380-cipher KB health, 5-tier lifecycle counts, hot opportunities, deprecated migration watchlist, watchlist/inbox/budget) or run a batch compliance & SAC audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["briefing", "batch_audit"], "default": "briefing"},
                "status": {"type": "string"},
                "portfolio_id": {"type": "string"},
                "ciphers": {"type": "string"},
                "limit": {"type": "integer", "default": 15},
            },
        },
    },
]


def call_tool(name: str, arguments: Dict[str, Any], *, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Dispatch a single MCP tool call and return a JSON-serializable result dict."""
    path = db_path or DB_PATH
    conn = init_db(path)
    try:
        args = arguments or {}
        if name == "symagent_search_kb":
            q = str(args.get("query") or "").strip()
            kind = str(args.get("kind") or "all").strip()
            limit = max(1, min(30, int(args.get("limit") or 8)))
            return kb.search(conn, q, kind=None if kind == "all" else kind, limit=limit)

        if name == "symagent_cipher_frontier":
            c = str(args.get("cipher") or "").strip()
            if c:
                return long_horizon.get_cipher_attack_frontier(conn, c)
            frontiers = long_horizon.list_all_attack_frontiers(conn)
            return {"count": len(frontiers), "frontiers": frontiers}

        if name == "symagent_verify_kat":
            c = str(args.get("cipher") or "").strip() or None
            return health.verify_vectors(conn, cipher=c)

        if name == "symagent_run_analysis":
            c = str(args["cipher"]).strip().lower()
            method = str(args.get("method") or "differential").strip().lower()
            rounds = int(args.get("rounds") or 4)
            timeout = float(args.get("timeout") or 15.0)
            try:
                return run_search(c, method, rounds, timeout=timeout)
            except Exception:
                # Fall back to long_horizon frontier analyzer probe
                status, score, is_disc, summary, metrics = long_horizon._execute_probe(
                    conn, "frontier_analyzer", {"cipher": c, "round_scale": max(1, rounds // 2)}
                )
                return {"status": status, "score": score, "is_discovery": is_disc, "summary": summary, "metrics": metrics}

        if name == "symagent_reproduce_paper":
            p = str(args.get("paper") or "").strip()
            if not p:
                return {
                    "stats": paper_repro_suite.reproduction_stats(),
                    "sample": paper_repro_suite.list_reproductions()[:20],
                }
            return paper_repro_suite.run_reproduction(p)

        if name == "symagent_export_model":
            preset = str(args.get("preset") or "present").strip().lower()
            rounds = max(1, min(6, int(args.get("rounds") or 2)))
            verify_live = bool(args.get("verify_live", True))
            include_content = bool(args.get("include_content", False))
            return model_exporter.export_all_formats(
                preset, rounds=rounds, verify_live=verify_live, include_content=include_content
            )

        if name == "symagent_paper_graph":
            pkg = graph_lib.build_paper_knowledge_graph(conn)
            limit = max(1, min(100, int(args.get("limit") or 25)))
            cipher_q = str(args.get("cipher") or "").strip().lower()
            method_q = str(args.get("method") or "").strip().lower()
            paper_q = str(args.get("paper") or "").strip()
            if not (cipher_q or method_q or paper_q):
                return {"stats": pkg["stats"], "analytics": pkg["analytics"]}
            nodes_by_id = {n["id"]: n for n in pkg["nodes"]}
            if paper_q:
                pid = paper_q if paper_q.startswith("paper:") else f"paper:{paper_q}"
                node = nodes_by_id.get(pid)
                if not node:
                    raise KeyError(f"paper not found in knowledge graph: {paper_q}")
                neighbors = []
                for e in pkg["edges"]:
                    if e["source"] == pid and e["target"] in nodes_by_id:
                        neighbors.append({"relation": e["type"], "direction": "out", "node": nodes_by_id[e["target"]]})
                    elif e["target"] == pid and e["source"] in nodes_by_id:
                        neighbors.append({"relation": e["type"], "direction": "in", "node": nodes_by_id[e["source"]]})
                return {"paper": node, "neighbor_count": len(neighbors), "neighbors": neighbors[:limit]}
            paper_ciphers: Dict[str, set] = {}
            paper_methods: Dict[str, set] = {}
            for e in pkg["edges"]:
                src, tgt, etype = e["source"], e["target"], e["type"]
                if src.startswith("paper:"):
                    if etype in ("analyzes", "mentions") and tgt.startswith("cipher:"):
                        paper_ciphers.setdefault(src, set()).add(tgt.split(":", 1)[1].lower())
                    elif etype == "uses_method" and tgt.startswith("method:"):
                        paper_methods.setdefault(src, set()).add(tgt.split(":", 1)[1].lower())
            matched = []
            for n in pkg["nodes"]:
                if n["type"] != "paper":
                    continue
                meta = n.get("meta") or {}
                c_set = set(paper_ciphers.get(n["id"], set())) | {
                    str(x).lower() for x in (meta.get("repro_ciphers") or meta.get("ciphers") or [])
                }
                m_set = set(paper_methods.get(n["id"], set())) | {
                    str(x).lower() for x in (meta.get("methods") or [])
                }
                if cipher_q and cipher_q not in c_set:
                    continue
                if method_q and method_q not in m_set:
                    continue
                matched.append({
                    "slug": meta.get("slug"),
                    "title": n.get("label"),
                    "year": meta.get("year"),
                    "verified": meta.get("verified"),
                    "ciphers": sorted(c_set),
                    "methods": sorted(m_set),
                    "skill_name": meta.get("skill_name"),
                })
            matched.sort(key=lambda x: (-(x.get("year") or 0), str(x.get("slug") or "")))
            return {
                "filter": {"cipher": cipher_q or None, "method": method_q or None},
                "matched_count": len(matched),
                "papers": matched[:limit],
            }

        if name == "symagent_spn_suite":
            c = str(args.get("cipher") or "").strip().lower()
            if not c:
                return {
                    "count": len(spn_ciphers.ALL_SPN_SPECS),
                    "ciphers": [
                        {
                            "slug": slug,
                            "name": spec.name,
                            "block_bits": spec.block_bits,
                            "sbox_bits": spec.sbox_bits,
                            "is_bit_permutation": spec.perm is not None,
                        }
                        for slug, spec in spn_ciphers.ALL_SPN_SPECS.items()
                    ],
                    "methods": [
                        "differential", "linear", "integral",
                        "impossible-differential", "zero-correlation-linear",
                        "boomerang", "differential-linear", "key-recovery",
                    ],
                }
            method = str(args.get("method") or "differential").strip().lower()
            rounds = max(1, min(10, int(args.get("rounds") or 2)))
            timeout = float(args.get("timeout") or 15.0)
            extra = {"engine": "cpsat"} if method == "differential" and c in ("qarma64", "serpent") else {}
            if method == "integral":
                extra["bits"] = [0, 1]
            return run_search(c, method, rounds, timeout=timeout, **extra)

        if name == "symagent_mission_start":
            m = long_horizon.create_mission(
                conn,
                goal=str(args["goal"]),
                cipher_slug=str(args["cipher"]),
                direction=str(args.get("direction") or "auto"),
                max_iterations=int(args.get("max_iterations") or 20),
                stop_on_discovery=bool(args.get("stop_on_discovery", True)),
            )
            if bool(args.get("background")):
                return long_horizon.start_mission_background(path, int(m["id"]))
            steps = max(1, min(50, int(args.get("initial_steps") or 3)))
            return long_horizon.run_mission(conn, int(m["id"]), max_steps=steps)

        if name == "symagent_mission_step":
            return long_horizon.run_mission(
                conn, int(args["mission_id"]), max_steps=max(1, min(100, int(args.get("steps") or 5)))
            )

        if name == "symagent_mission_status":
            mid = args.get("mission_id")
            if mid is not None:
                return long_horizon.get_mission(conn, int(mid))
            return {"missions": long_horizon.list_missions(conn)}

        if name == "symagent_mission_stop":
            return long_horizon.stop_mission(conn, int(args["mission_id"]))

        if name == "symagent_living_memory":
            act = str(args.get("action") or "read").strip().lower()
            sec = str(args.get("section") or "SYMBOLIC_CARDS").strip()
            if act == "append":
                entry = str(args.get("entry") or "").strip()
                return living_memory.append_entry(sec, entry)
            return living_memory.read_section(sec)

        if name == "symagent_spn_hull":
            c = str(args.get("cipher") or "present").strip().lower()
            rounds = max(1, min(8, int(args.get("rounds") or 2)))
            max_trails = max(1, min(64, int(args.get("max_trails") or 12)))
            timeout = float(args.get("timeout") or 20.0)
            if bool(args.get("linear")):
                return spn_hull.estimate_linear_hull(c, rounds, max_trails=max_trails, timeout=timeout)
            return spn_hull.estimate_diff_hull(c, rounds, max_trails=max_trails, timeout=timeout)

        if name == "symagent_rebound_analyze":
            c = str(args.get("cipher") or "skinny").strip().lower()
            return rebound_analyzer.analyze_rebound(
                c,
                inbound_rounds=max(1, min(4, int(args.get("inbound_rounds") or 2))),
                outbound_forward=max(1, min(6, int(args.get("outbound_forward") or 2))),
                outbound_backward=max(1, min(6, int(args.get("outbound_backward") or 2))),
                seed=int(args.get("seed") or 42),
            )

        if name == "symagent_mitm_analyze":
            preset = str(args.get("preset") or "present").strip().lower()
            return mitm_analyzer.analyze_mitm_dag(
                preset,
                rounds=max(2, min(10, int(args.get("rounds") or 3))),
                key_bits=max(32, min(512, int(args.get("key_bits") or 128))),
                timeout=float(args.get("timeout") or 15.0),
            )

        if name == "symagent_empirical_verify":
            c = str(args.get("cipher") or "present").strip().lower()
            mode = str(args.get("mode") or "diff").strip().lower()
            rounds = max(1, min(12, int(args.get("rounds") or 2)))
            in_val = int(str(args.get("input_diff") or "0xf"), 0)
            out_val = int(str(args.get("output_diff") or "0x1"), 0)
            samples = max(64, min(65536, int(args.get("samples") or 4096)))
            seed = int(args.get("seed") or 42)
            if mode == "dl":
                return empirical_verifier.verify_dl_empirical(c, rounds, in_val, out_val, samples=samples, seed=seed)
            if mode == "boomerang":
                return empirical_verifier.verify_boomerang_quartet_empirical(c, rounds, in_val, out_val, samples=samples, seed=seed)
            return empirical_verifier.verify_differential_empirical(c, rounds, in_val, out_val, samples=samples, seed=seed)

        if name == "symagent_audit_8bit_sboxes":
            sname = str(args.get("name") or "").strip().lower()
            if sname:
                reg = sbox_analyzer.builtin_8bit_sboxes()
                if sname not in reg:
                    raise KeyError(f"unknown 8-bit S-box '{sname}'; available: {sorted(reg.keys())}")
                label, table = reg[sname]
                return sbox_analyzer.profile_8bit_sbox(table, name=label)
            return sbox_analyzer.audit_all_8bit_sboxes()

        if name == "symagent_dag_prove":
            preset = str(args.get("preset") or "present").strip().lower()
            mode = str(args.get("mode") or "impossible").strip().lower()
            rounds = max(1, min(8, int(args.get("rounds") or 2)))
            in_val = int(str(args.get("input_value") or "0x1"), 0)
            out_val = int(str(args.get("output_value") or "0x1"), 0)
            timeout = float(args.get("timeout") or 15.0)
            dag = cipher_ir.build_preset_dag(preset, rounds=rounds)
            in_dict = {name: (in_val if i == 0 else 0) for i, name in enumerate(dag.inputs())}
            out_dict = {name: (out_val if i == 0 else 0) for i, name in enumerate(dag.outputs())}
            if mode == "zero-correlation":
                return dag.check_zero_correlation(in_dict, out_dict, timeout=timeout)
            return dag.check_impossible_differential(in_dict, out_dict, timeout=timeout)

        if name == "symagent_wide_trail":
            slug = str(args.get("slug") or "").strip().lower()
            if not slug:
                return wide_trail.audit_all_diffusion_layers()
            rounds = max(1, min(8, int(args.get("rounds") or 4)))
            timeout = float(args.get("timeout") or 10.0)
            mat_info = wide_trail.analyze_diffusion_matrix(slug)
            wt_bound = wide_trail.prove_wide_trail_active_bound(slug, rounds=rounds, timeout=timeout)
            return {"matrix": mat_info, "wide_trail_bound": wt_bound, "verified": bool(mat_info["verified"] and wt_bound["verified"])}

        if name == "symagent_conditional_cube":
            c = str(args.get("cipher") or "ascon").strip().lower()
            rounds = int(args.get("rounds") or (3 if c == "ascon" else 288))
            cube_dim = max(2, min(6, int(args.get("cube_dim") or 4)))
            seed = int(args.get("seed") or 42)
            return conditional_cube.analyze_conditional_cube(c, rounds=rounds, cube_dim=cube_dim, seed=seed)

        if name == "symagent_fault_sidechannel":
            mode = str(args.get("mode") or "suite").strip().lower()
            seed = int(args.get("seed") or 42)
            if mode == "dfa":
                return fault_sidechannel.run_aes128_dfa_piret_quisquater(seed=seed)
            if mode == "cpa":
                return fault_sidechannel.run_aes128_cpa_simulation(
                    num_traces=max(40, min(500, int(args.get("num_traces") or 120))),
                    noise_sigma=float(args.get("noise_sigma") or 1.2),
                    seed=seed,
                )
            if mode == "sifa":
                return fault_sidechannel.run_aes_sifa_simulation(seed=seed)
            return fault_sidechannel.run_physical_cryptanalysis_suite(seed=seed)

        if name == "symagent_quantum_eval":
            mode = str(args.get("mode") or "portfolio").strip().lower()
            if mode == "grover":
                c = str(args.get("cipher") or "aes-128").strip().lower()
                return quantum_analyzer.evaluate_grover_maxdepth(c)
            if mode == "collision":
                return quantum_analyzer.evaluate_quantum_collision(int(args.get("digest_bits") or 256))
            if mode == "simon":
                cons = str(args.get("construction") or "even-mansour").strip().lower()
                return quantum_analyzer.evaluate_simon_and_gms(cons)
            return quantum_analyzer.audit_quantum_portfolio()

        if name == "symagent_hash_collision":
            mode = str(args.get("mode") or "suite").strip().lower()
            seed = int(args.get("seed") or 42)
            if mode == "md4_multistep":
                return hash_collision_engine.analyze_md4_modular_and_multistep(samples=128, seed=seed)
            if mode == "sha256_neutral":
                return hash_collision_engine.analyze_sha256_neutral_bits(target_step=10, trials=64, seed=seed)
            if mode == "expandable_preimage":
                return hash_collision_engine.run_expandable_second_preimage(state_bits=16, k=5, seed=seed)
            if mode == "diamond_herding":
                return hash_collision_engine.run_diamond_herding_attack(state_bits=16, k=4, seed=seed)
            return hash_collision_engine.run_hash_collision_suite(seed=seed)

        if name == "symagent_neural_distinguisher":
            return neural_distinguisher.train_and_evaluate_neural_distinguisher(
                str(args.get("cipher") or "speck32").strip().lower(),
                rounds=max(3, min(7, int(args.get("rounds") or 5))),
                train_samples=max(400, min(4000, int(args.get("train_samples") or 1200))),
                test_samples=max(200, min(2000, int(args.get("test_samples") or 800))),
                seed=int(args.get("seed") or 42),
            )

        if name == "symagent_algebraic_ao":
            mode = str(args.get("mode") or "both").strip().lower()
            seed = int(args.get("seed") or 42)
            if mode == "courtois_meier":
                return algebraic_stream_ao.run_courtois_meier_algebraic_attack(
                    lfsr_len=max(12, min(20, int(args.get("lfsr_len") or 16))), seed=seed
                )
            if mode == "ao_cico":
                return algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
            cm = algebraic_stream_ao.run_courtois_meier_algebraic_attack(lfsr_len=16, seed=seed)
            ao = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
            return {"courtois_meier": cm, "ao_cico": ao, "verified": bool(cm["verified"] and ao["verified"])}

        if name == "symagent_tweakey_analyze":
            c = str(args.get("cipher") or "").strip().lower()
            rounds = int(args.get("rounds") or 5)
            timeout = float(args.get("timeout") or 10.0)
            if c:
                return tweakey_analyzer.compare_tweakey_models(c, rounds=rounds, timeout=timeout)
            return tweakey_analyzer.audit_all_tweakey_ciphers(rounds=rounds, timeout=timeout)

        if name == "symagent_arx_dl":
            c = str(args.get("cipher") or "").strip().lower()
            rounds = int(args.get("rounds") or 0)
            samples = int(args.get("samples") or 2048)
            seed = int(args.get("seed") or 42)
            if c:
                return arx_dl_analyzer.sweep_arx_differential_linear(c, rounds=rounds or None, samples=samples, seed=seed)
            return arx_dl_analyzer.audit_all_arx_dl(samples=samples, seed=seed)

        if name == "symagent_connectivity_audit":
            bits = str(args.get("bits") or "all").strip().lower()
            c = str(args.get("cipher") or "").strip().lower() or None
            res = connectivity_analyzer.audit_all_sbox_connectivity(bits=bits, cipher=c)
            if bool(args.get("include_division", False)):
                res["spn_division_audit"] = connectivity_analyzer.audit_spn_division_bounds()
            return res

        if name == "symagent_impossible_zc":
            c = str(args.get("cipher") or "").strip().lower()
            if c in impossible_zc_analyzer.SPN_TRUNCATED_SPECS:
                sp = impossible_zc_analyzer.SPN_TRUNCATED_SPECS[c]
                m = str(args.get("mode") or "impossible")
                r = int(args.get("rounds") or 0) or (sp.known_zc_rounds if m == "zc" else sp.known_id_rounds)
                return impossible_zc_analyzer.prove_spn_impossible_or_zc(c, r, mode=m)
            if c:
                return impossible_zc_analyzer.prove_gfn_umethod_impossible(c)
            return impossible_zc_analyzer.audit_all_impossible_and_zc()

        if name == "symagent_invariant_audit":
            m = str(args.get("mode") or "all").strip().lower()
            samples = int(args.get("samples") or 500)
            if m == "sbox4":
                return invariant_subspace_prover.audit_all_sbox4_invariants()
            if m == "midori":
                return invariant_subspace_prover.prove_midori64_nonlinear_invariant(samples=samples)
            if m == "printcipher":
                return invariant_subspace_prover.prove_printcipher48_invariant_subspace(samples=samples)
            if m == "aes":
                return invariant_subspace_prover.prove_aes128_subspace_trails()
            return invariant_subspace_prover.audit_all_invariants()

        if name == "symagent_slide_rx_audit":
            m = str(args.get("mode") or "all").strip().lower()
            if m == "slide":
                return algebraic_slide_prover.prove_slide_and_advanced_slide()
            if m == "symmetry":
                return algebraic_slide_prover.prove_related_key_symmetries()
            if m == "bcd":
                return algebraic_slide_prover.prove_higher_order_bcd_degrees()
            if m == "rx":
                return algebraic_slide_prover.prove_rx_differential_arx()
            return algebraic_slide_prover.audit_all_algebraic_slide_rx()

        if name == "symagent_mode_security_lab":
            return aead_mode_security_lab.run_mode_security_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_kb_freshness_audit":
            return kb_freshness_auditor.run_kb_freshness_audit(conn)

        if name == "symagent_fpe_cryptanalysis_lab":
            return fpe_cryptanalysis_lab.run_fpe_cryptanalysis_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_sponge_zk_lab":
            return sponge_zk_cryptanalysis_lab.run_sponge_zk_cryptanalysis_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_telecom_kdf_lab":
            return telecom_kdf_mode_lab.run_telecom_kdf_mode_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_quantum_circuit_lab":
            return quantum_circuit_depth_lab.run_quantum_circuit_depth_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_masking_fault_lab":
            return sidechannel_masking_fault_lab.run_sidechannel_masking_fault_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_committing_xts_kw_lab":
            return key_wrap_xts_committing_lab.run_key_wrap_xts_committing_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_key_recovery_stitcher":
            if args.get("cipher"):
                dr_val = args.get("dist_rounds")
                return key_recovery_stitcher.stitch_key_recovery(
                    cipher=str(args["cipher"]),
                    dist_rounds=int(dr_val) if dr_val is not None else None,
                    r_in=int(args.get("r_in") if args.get("r_in") is not None else 1),
                    r_out=int(args.get("r_out") if args.get("r_out") is not None else 1),
                    attack_mode=str(args.get("attack_mode") or "differential"),
                )
            return key_recovery_stitcher.run_key_recovery_stitching_lab(mode=str(args.get("mode") or "all"))

        if name == "symagent_zk_algebraic_solver":
            return zk_algebraic_solver.run_zk_algebraic_solver(mode=str(args.get("mode") or "all"))

        if name == "symagent_eval_ablation_suite":
            from . import evals_benchmark

            return evals_benchmark.run_eval_ablation_suite(
                conn,
                record_db=bool(args.get("record_db", False)),
                export_paths=bool(args.get("export_paths", False)),
            )

        if name == "symagent_library_distill":
            from . import library as library_lib

            return library_lib.distill_cards_for_paper(
                conn,
                str(args["paper"]),
                use_llm=bool(args.get("use_llm", True)),
                max_pages=int(args.get("max_pages") or 12),
            )

        if name == "symagent_usage_stats":
            from . import usage as usage_lib

            return usage_lib.summary(conn, since=args.get("since"))

        if name == "symagent_audit_custom_cipher":
            from .analysis import custom_cipher_auditor

            raw_spec = str(args["spec"]).strip()
            spec_in = custom_cipher_auditor.CUSTOM_CIPHER_TEMPLATES.get(raw_spec, raw_spec)
            return custom_cipher_auditor.audit_custom_cipher(
                spec_in,
                dist_rounds=int(args.get("dist_rounds") or 3),
                r_in=int(args.get("r_in") if args.get("r_in") is not None else 1),
                r_out=int(args.get("r_out") if args.get("r_out") is not None else 1),
            )

        if name == "symagent_library_extract_attacks":
            from . import kb_extract as kb_extract_lib

            return kb_extract_lib.extract_from_library_paper(
                conn,
                str(args["paper_id"]),
                mode=str(args.get("mode") or "auto"),
                apply=bool(args.get("apply", False)),
            )

        if name == "symagent_assess_research_value":
            from . import prior_art

            tr = args.get("target_rounds")
            return prior_art.assess_research_value(
                conn,
                str(args["goal"]),
                cipher=args.get("cipher") or None,
                method=args.get("method") or None,
                target_rounds=int(tr) if tr is not None else None,
                attack_model=args.get("attack_model") or None,
                online=bool(args.get("online", True)),
                since=str(args.get("since") or "2018-01-01"),
                auto_ingest_drafts=bool(args.get("auto_ingest_drafts", False)),
            )

        if name == "symagent_search_online_literature":
            from . import prior_art

            cslug = str(args.get("cipher") or "").strip().lower() or None
            cname = None
            if cslug:
                crow = kb.get_cipher(conn, cslug)
                if crow:
                    cname = str(crow.get("name") or "")
            return prior_art.search_online_literature(
                conn,
                str(args["query"]),
                cipher_name=cname,
                cipher_slug=cslug,
                method=args.get("method") or None,
                since=str(args.get("since") or "2020-01-01"),
                limit_per_source=int(args.get("limit_per_source") or 5),
                auto_ingest_drafts=bool(args.get("auto_ingest_drafts", False)),
            )

        if name == "symagent_run_autonomous_research_team":
            from . import director

            return director.run_autonomous_research(
                conn,
                str(args["topic"]),
                mode=str(args.get("mode") or "auto"),
                online_prior_art=bool(args.get("online_prior_art", True)),
                max_researchers=int(args.get("max_researchers") or 5),
                parallel=bool(args.get("parallel", True)),
            )

        if name == "symagent_recommend_research_topics":
            from . import prior_art

            return prior_art.recommend_research_topics(
                conn,
                family=(str(args.get("family") or "").strip() or None),
                limit=int(args.get("limit") or 8),
            )

        if name == "symagent_watchlist_check":
            from . import watchlist as watchlist_lib

            act = str(args.get("action") or "check").strip().lower()
            if act == "schedule":
                return watchlist_lib.schedule_instructions()
            if act == "list":
                items = watchlist_lib.list_watches(conn)
                return {"ok": True, "count": len(items), "items": items}
            if act == "add":
                item = watchlist_lib.add_watch(conn, str(args.get("topic") or ""))
                return {"ok": True, "item": item}
            if act == "remove":
                wid = int(args["watch_id"])
                return {"ok": watchlist_lib.remove_watch(conn, wid), "watch_id": wid}
            wid = args.get("watch_id")
            return watchlist_lib.check_watchlist(
                conn,
                watch_id=int(wid) if wid is not None else None,
                online=bool(args.get("online", True)),
                auto_ingest_drafts=bool(args.get("auto_ingest_drafts", False)),
            )

        if name == "symagent_draft_research_paper":
            from . import paper_drafter

            return paper_drafter.draft_paper_from_director_run(
                conn,
                int(args["run_id"]),
                style=str(args.get("style") or "zh_thesis"),
                author=str(args.get("author") or "SymAgent Autonomous Research Team"),
                title=(str(args.get("title") or "").strip() or None),
            )

        if name == "symagent_autopipeline":
            from . import autopipeline

            raw_topics = args.get("topics")
            topics = [str(x).strip() for x in raw_topics if str(x).strip()] if isinstance(raw_topics, list) else None
            return autopipeline.run_autopipeline(
                conn,
                topics=topics,
                top_n=max(1, min(4, int(args.get("top_n") or 1))),
                family=(str(args.get("family") or "").strip() or None),
                mode=str(args.get("mode") or "local"),
                online_prior_art=bool(args.get("online_prior_art", False)),
                paper_style=str(args.get("paper_style") or "zh_thesis"),
                register_watchlist=bool(args.get("register_watchlist", True)),
            )

        if name == "symagent_kb_sync":
            from . import kb_sync

            return kb_sync.run_kb_sync(
                conn,
                export_artifacts=bool(args.get("export_artifacts", True)),
                fix_fts=bool(args.get("fix_fts", True)),
                normalize_taxonomy=False,
            )

        if name == "symagent_inbox_triage":
            from . import inbox_curator

            act = str(args.get("action") or "triage").strip().lower()
            if act in ("dismiss_noise", "approve_recommended"):
                return inbox_curator.batch_curate_inbox(conn, action=act)
            return inbox_curator.triage_inbox_drafts(conn, limit=int(args.get("limit") or 50))

        if name == "symagent_lit_review":
            from . import lit_review

            return lit_review.generate_literature_review(
                conn,
                ciphers=args.get("ciphers") or None,
                family=(str(args.get("family") or "").strip() or None),
                method=(str(args.get("method") or "").strip() or None),
                query_text=(str(args.get("query") or "").strip() or None),
                since_year=int(args["since_year"]) if args.get("since_year") else None,
                limit_papers=int(args.get("limit_papers") or 35),
            )

        if name == "symagent_project_workspace":
            from . import projects as _proj

            act = str(args.get("action") or "list").strip().lower()
            if act == "list":
                items = _proj.list_projects(conn)
                return {"ok": True, "count": len(items), "projects": items}
            if act == "create":
                return _proj.create_project(
                    conn,
                    str(args.get("title") or ""),
                    description=str(args.get("description") or ""),
                    target_ciphers=args.get("target_ciphers"),
                    notes_md=str(args.get("notes_md") or ""),
                )
            if act == "get":
                p = _proj.get_project(conn, args.get("project_id") or args.get("title"))
                return {"ok": p is not None, "project": p}
            if act == "attach":
                return _proj.attach_item(
                    conn,
                    int(args["project_id"]),
                    kind=str(args.get("kind") or "note"),
                    item_ref=str(args.get("item_ref") or ""),
                    title=str(args.get("title") or ""),
                )
            if act == "update_notes":
                return _proj.update_project(conn, int(args["project_id"]), notes_md=str(args.get("notes_md") or ""))
            return {"ok": False, "error": f"unknown action: {act}"}

        if name == "symagent_kb_gap_hunter":
            from . import notifications

            res = notifications.hunt_kb_and_research_gaps(conn, limit=int(args.get("limit") or 10))
            if bool(args.get("include_notifications", True)):
                res["notifications"] = notifications.get_live_notifications(conn)
            return res

        if name == "symagent_budget_and_scorecard":
            from . import scorecard as _sc
            from . import usage as _usage

            sc = _sc.build(conn, include_graph=False)
            out: Dict[str, Any] = {
                "ok": True,
                "kb": sc["kb"],
                "scores": sc["scores"],
                "budget": _usage.check_budget_status(conn),
                "preflight_estimate": _usage.estimate_director_run_cost_usd(
                    researchers=int(args.get("researchers") or 5),
                    model=str(args.get("model") or "deepseek-chat"),
                ),
            }
            if bool(args.get("include_latex", True)):
                out["latex_table"] = _sc.to_latex_table(sc)
            return out

        if name == "symagent_cipher_dossier":
            from . import dossier as _dossier

            return _dossier.generate_cipher_dossier(
                conn,
                str(args.get("cipher") or ""),
                run_solvers=bool(args.get("run_solvers", True)),
            )

        if name == "symagent_security_heatmap":
            from . import heatmap as _heatmap

            rep = _heatmap.build_security_heatmap(conn)
            out = dict(rep)
            if bool(args.get("include_latex", False)):
                out["latex_table"] = _heatmap.to_latex_table(rep)
            if bool(args.get("include_csv", False)):
                out["csv"] = _heatmap.to_csv(rep)
            return out

        if name == "symagent_cipher_playground":
            from . import playground as _pg

            return _pg.run_cipher_playground(
                conn,
                str(args.get("cipher") or "present"),
                key_hex=args.get("key_hex"),
                iv_hex=args.get("iv_hex"),
                plaintext_hex=args.get("plaintext_hex"),
                variant=args.get("variant"),
                counter=args.get("counter"),
                flip_target=str(args.get("flip_target") or "plaintext"),
                flip_bit=int(args.get("flip_bit") or 0),
                sweep_bits=int(args.get("sweep_bits") or 0),
            )

        if name == "symagent_portfolio_audit":
            from . import portfolio as _pf

            rep = _pf.assess_cipher_portfolio(
                conn,
                portfolio=args.get("portfolio"),
                ciphers=args.get("ciphers"),
                run_kats=bool(args.get("run_kats", True)),
            )
            out = dict(rep)
            if bool(args.get("include_latex", False)):
                out["latex_table"] = _pf.to_latex_table(rep)
            if bool(args.get("include_csv", False)):
                out["csv"] = _pf.to_csv(rep)
            return out

        if name == "symagent_smart_pick":
            from . import kb_dispatch as _kbd

            resolve_q = str(args.get("resolve") or "").strip()
            if resolve_q:
                return _kbd.get_cipher_manifest(conn, resolve_q)
            return _kbd.smart_select_ciphers(
                conn,
                status=args.get("status"),
                family=args.get("family"),
                solver=args.get("solver"),
                min_key_bits=args.get("min_key_bits"),
                pq_ready=bool(args.get("pq_ready", False)),
                query_text=args.get("query"),
                limit=int(args.get("limit") or 20),
            )

        if name == "symagent_auto_analyze":
            from . import kb_dispatch as _kbd

            return _kbd.auto_analyze_cipher(
                conn,
                str(args.get("cipher") or "present"),
                depth=str(args.get("depth") or "standard"),
            )

        if name == "symagent_daily_briefing":
            from . import automation_hub as _ah

            mode = str(args.get("mode") or "briefing").strip().lower()
            if mode == "batch_audit":
                raw_c = args.get("ciphers")
                c_list = [x.strip() for x in str(raw_c).replace("，", ",").split(",") if x.strip()] if raw_c else None
                return _ah.run_batch_cipher_audit(
                    conn,
                    status=args.get("status"),
                    portfolio_id=args.get("portfolio_id"),
                    ciphers=c_list,
                    limit=int(args.get("limit") or 15),
                )
            return _ah.generate_daily_briefing(conn)

        raise KeyError(f"unknown MCP tool: {name}")
    finally:
        conn.close()


def handle_jsonrpc(req: Dict[str, Any], *, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Process one MCP JSON-RPC 2.0 request object and return a response object (or None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        cfg = load_config()
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "symagent-mcp",
                    "version": str(cfg.get("platform", {}).get("version") or "0.4.0"),
                },
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") or {}
        try:
            res = call_tool(tname, targs, db_path=db_path)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(*, db_path: Optional[Path] = None) -> int:
    """Run the MCP JSON-RPC 2.0 server over stdin/stdout (newline-delimited JSON)."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc(req, db_path=db_path)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
