"""Machine-Callable KB Action Index, Cipher Alias Resolver & Migration Advisor.

Makes the 380-cipher knowledge base directly callable by Web UI, CLI, MCP 2.9,
and DeepSeek Agents without hardcoding cipher slugs or guessing which solvers
support which primitive:

1. `resolve_cipher_slug(conn, raw_query)`:
   Resolves exact slugs, Chinese/standard aliases (e.g. `国密SM4`, `FIPS 197`,
   `SP 800-232`, `3GPP EEA3`, `Rijndael`, `Triple-DES`), variant names, and
   fuzzy queries to canonical KB slugs with confidence scores and suggestions.
2. `rebuild_cipher_action_index(conn)`:
   Populates SQLite `cipher_action_index` for all 380 ciphers with exact flags
   across all 12 executable solver engines, exact solver registry keys, reverse
   aliases, safety margin, PQ readiness, and prebuilt Web/API/CLI/MCP/Agent
   invocation endpoints.
3. `get_cipher_manifest(conn, slug_or_alias)`:
   Returns a single machine-callable manifest JSON for any cipher or alias,
   including automatic migration advice when the cipher is `deprecated` or
   `legacy`.
4. `smart_select_ciphers(conn, ...)`:
   Multi-dimensional structured picker over `cipher_action_index` (lifecycle
   status × family × solver capability × key bits × safety margin × PQ readiness
   × free text) with facet summaries.
5. `recommend_cipher_migration(conn, slug_or_alias)`:
   Curated + family-ranked migration recommendations (`⭐ 常用` / `🔥 热门`) for
   any `⛔ 废弃` or `🕰️ 遗留` cipher, complete with 1-click `/compare` links.
"""

from __future__ import annotations

import difflib
import json
import re
import sqlite3
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import lifecycle as _lifecycle
from .db import jdump, jload, query, query_one, utcnow


# ---------------------------------------------------------------------------
# 1. Machine-Callable Solver Capability Catalog (12 executable engines)
# ---------------------------------------------------------------------------

SOLVER_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "kat_verify",
        "label_zh": "KAT 向量核验",
        "badge": "✅ KAT",
        "category": "runtime",
        "description": "使用官方标准已知答案测试向量（KAT）逐位验证参考实现正确性",
        "cli_template": "symagent verify {slug}",
        "web_template": "/ciphers/{slug}",
        "agent_tool": "run_cipher_playground",
        "mcp_tool": "symagent_playground",
    },
    {
        "id": "playground_avalanche",
        "label_zh": "实时加解密与雪崩",
        "badge": "⚡ 雪崩",
        "category": "runtime",
        "description": "零配置运行真实加解密往返与单比特翻转 SAC 严格雪崩热区扫描",
        "cli_template": "symagent playground {slug}",
        "web_template": "/playground?cipher={slug}",
        "agent_tool": "run_cipher_playground",
        "mcp_tool": "symagent_playground",
    },
    {
        "id": "dossier",
        "label_zh": "全自动档案卡",
        "badge": "📋 档案卡",
        "category": "reporting",
        "description": "一键聚合结构参数、标准出处、SOTA 攻击、活体求解并导出 MD/LaTeX",
        "cli_template": "symagent dossier {slug}",
        "web_template": "/ciphers/{slug}/dossier",
        "agent_tool": "generate_cipher_dossier",
        "mcp_tool": "symagent_cipher_dossier",
    },
    {
        "id": "spn_cpsat",
        "label_zh": "SPN CP-SAT 差分/线性",
        "badge": "🧩 SPN CP-SAT",
        "category": "solver",
        "description": "OR-Tools CP-SAT 精确求证明最优差分/线性活跃 S 盒下界与轨迹",
        "cli_template": "symagent auto {slug} --depth standard",
        "web_template": "/workbench",
        "agent_tool": "run_spn_cpsat_search",
        "mcp_tool": "symagent_spn_cpsat_search",
    },
    {
        "id": "spn_sandwich_bct_dlct",
        "label_zh": "BCT/DLCT 三明治",
        "badge": "🥪 三明治",
        "category": "solver",
        "description": "精确 BCT 回飞镖连通表与 DLCT 差分-线性连接表三明治概率评估",
        "cli_template": "symagent key-recovery --cipher {slug}",
        "web_template": "/key-recovery-lab",
        "agent_tool": "run_key_recovery_stitcher",
        "mcp_tool": "symagent_key_recovery_stitch",
    },
    {
        "id": "sbox_8bit_fwht",
        "label_zh": "8-bit S 盒分析",
        "badge": "🎲 8-bit S盒",
        "category": "component",
        "description": "精确计算 8-bit S 盒 DDT、FWHT LAT、代数次数、BCT 与差分分支数",
        "cli_template": "symagent audit-sboxes-8bit",
        "web_template": "/sbox-explorer",
        "agent_tool": "analyze_sbox_exact",
        "mcp_tool": "symagent_sbox_analyze",
    },
    {
        "id": "cipher_dag",
        "label_zh": "CipherDAG 统一 IR",
        "badge": "📐 CipherDAG",
        "category": "formal",
        "description": "统一中间表示（IR）与图级 S 盒/ARX/Feistel 形式化建模",
        "cli_template": "symagent dag-prove --cipher {dag_preset}",
        "web_template": "/formal-studio",
        "agent_tool": "export_formal_models",
        "mcp_tool": "symagent_formal_export",
    },
    {
        "id": "formal_export_4fmt",
        "label_zh": "四格式形式化导出",
        "badge": "📤 四格式导出",
        "category": "formal",
        "description": "一键导出 SMT-LIB2 / MiniZinc / MILP-LP / DIMACS-CNF 外部求解器模型",
        "cli_template": "symagent export-model --cipher {dag_preset}",
        "web_template": "/formal-studio",
        "agent_tool": "export_formal_models",
        "mcp_tool": "symagent_formal_export",
    },
    {
        "id": "key_recovery_stitcher",
        "label_zh": "密钥恢复缝合",
        "badge": "🔑 密钥恢复",
        "category": "attack",
        "description": "区分器前后双向密钥恢复扩展（Differential / Linear / Integral 三范式 + TikZ 图）",
        "cli_template": "symagent key-recovery --cipher {kr_key}",
        "web_template": "/key-recovery-lab",
        "agent_tool": "run_key_recovery_stitcher",
        "mcp_tool": "symagent_key_recovery_stitch",
    },
    {
        "id": "tweakey_cpsat",
        "label_zh": "TWEAKEY 相关调柄",
        "badge": "🔧 TWEAKEY",
        "category": "solver",
        "description": "SK / TK1 / TK2 / TK3 相关调柄 CP-SAT 精确活跃 S 盒搜索",
        "cli_template": "symagent tweakey --cipher {tweakey_key}",
        "web_template": "/tweakey-explorer",
        "agent_tool": "run_tweakey_cpsat",
        "mcp_tool": "symagent_tweakey_cpsat",
    },
    {
        "id": "impossible_zc",
        "label_zh": "不可能差分/零相关",
        "badge": "🚫 不可能差分",
        "category": "solver",
        "description": "CP-SAT 截断矛盾证明器与 GFN U-Method 不可能差分/零相关自动证明",
        "cli_template": "symagent impossible-zc --cipher {iz_key}",
        "web_template": "/formal-studio",
        "agent_tool": "prove_impossible_zc",
        "mcp_tool": "symagent_impossible_zc",
    },
    {
        "id": "quantum_maxdepth",
        "label_zh": "量子 MAXDEPTH 资源",
        "badge": "⚛️ 量子模型",
        "category": "quantum",
        "description": "Grover 量子电路深度、T-depth 与 NIST MAXDEPTH（2^40/2^64/2^96）抗量子安全评估",
        "cli_template": "symagent quantum-eval --cipher {quantum_key}",
        "web_template": "/quantum-lab",
        "agent_tool": "evaluate_quantum_security",
        "mcp_tool": "symagent_quantum_eval",
    },
]

SOLVER_META_BY_ID: Dict[str, Dict[str, Any]] = {item["id"]: item for item in SOLVER_CATALOG}


# ---------------------------------------------------------------------------
# 2. Curated Chinese + International Standard Alias Table
# ---------------------------------------------------------------------------

def _norm_token(text: str) -> str:
    s = str(text or "").strip().lower()
    s = s.replace("（", "(").replace("）", ")").replace("—", "-").replace("–", "-")
    return re.sub(r"[\s_\-/.:()]+", "", s)


CURATED_ALIASES: Dict[str, str] = {
    # Chinese & National Standards (国密 / 商密)
    "国密sm4": "sm4",
    "国密分组": "sm4",
    "商密4": "sm4",
    "sms4": "sm4",
    "gbt32907": "sm4",
    "gmt0002": "sm4",
    "sm4ecb": "sm4",
    "国密sm3": "sm3",
    "国密哈希": "sm3",
    "国密杂凑": "sm3",
    "商密3": "sm3",
    "gbt32905": "sm3",
    "gmt0004": "sm3",
    "祖冲之": "zuc",
    "国密祖冲之": "zuc",
    "祖冲之算法": "zuc",
    "zuc128": "zuc",
    "gmt0001": "zuc",
    "3gppeea3": "zuc",
    "eea3": "zuc",
    "eia3": "zuc-eia3",
    "3gppeia3": "zuc-eia3",
    "祖冲之256": "zuc-256",
    "zuc256": "zuc-256",
    # AES & NIST Standards
    "rijndael": "aes",
    "fips197": "aes",
    "aes128": "aes",
    "aes192": "aes",
    "aes256": "aes",
    "aes128gcm": "aes-gcm",
    "aes256gcm": "aes-256-gcm",
    "aesgcmsiv": "aes-gcm-siv",
    "rfc8452": "aes-gcm-siv",
    "rfc7253": "ocb3",
    "aesocb3": "ocb3",
    "rfc5297": "aes-siv",
    "sp80038d": "aes-gcm",
    "sp80038e": "aes-xts",
    "ieee1619": "aes-xts",
    "sp80038f": "aes-kw",
    # DES / 3DES / Deprecated Classics
    "三重des": "3des",
    "三重数据加密": "3des",
    "tripledes": "3des",
    "tdes": "3des",
    "desede": "3des",
    "desede3": "3des",
    "fips46": "des",
    "fips463": "des",
    "数据加密标准": "des",
    "arcfour": "rc4",
    "arc4": "rc4",
    "allegedrc4": "rc4",
    "rfc7465": "rc4",
    "sha1hash": "sha1",
    "sha-1": "sha1",
    "md5hash": "md5",
    # SHA-2 / SHA-3 / Modern Hashes
    "sha256hash": "sha256",
    "sha2256": "sha256",
    "fips1804": "sha256",
    "sha2512": "sha512",
    "keccak": "sha3",
    "sha3256": "sha3",
    "fips202": "sha3",
    "blake2": "blake2b",
    "rfc7693": "blake2b",
    # ChaCha / Salsa / Stream
    "rfc8439": "chacha20-poly1305",
    "rfc7539": "chacha20-poly1305",
    "chachapoly": "chacha20-poly1305",
    "chacha20poly1305": "chacha20-poly1305",
    "xchachapoly": "xchacha20-poly1305",
    "3gppeea1": "snow-3g",
    "eea1": "snow-3g",
    "snow3g": "snow-3g",
    "uia2": "snow-3g-uia2",
    "eia2": "snow-3g-uia2",
    "snow5g": "snow-v",
    "snowv": "snow-v",
    "snowvi": "snow-vi",
    # NIST LWC / Ascon / Lightweight
    "sp800232": "ascon-aead128",
    "nistlwc": "ascon-aead128",
    "美国新轻密标准": "ascon-aead128",
    "轻密标准": "ascon-aead128",
    "ascon128": "ascon",
    "ascon128a": "ascon",
    "asconaead128": "ascon-aead128",
    "present80": "present",
    "present128": "present",
    "skinny64": "skinny",
    "skinny128": "skinny",
    "skinny128128": "skinny",
    "skinny128256": "skinny",
    "skinny128384": "skinny",
    "gift64": "gift",
    "gift128": "gift",
    "giftcofb": "gift-cofb",
    "speck32": "speck",
    "speck64": "speck",
    "speck128": "speck",
    "simon32": "simon",
    "simon64": "simon",
    "simon128": "simon",
    "simeck32": "simeck",
    "cham64": "cham",
    "cham128": "cham",
    "qarma64": "qarma64",
    "qarma128": "qarma128",
    "qarmav264": "qarmav2",
    "qarmav2128": "qarmav2-128",
    "deoxys": "deoxys-bc",
    "deoxysbc": "deoxys-bc",
    "deoxys256": "deoxys-bc",
    "deoxys384": "deoxys-bc",
    "kiasu": "kiasu-bc",
    "kiasubc": "kiasu-bc",
    "tinyjambu128": "tinyjambu",
    "tinyjambu256": "tinyjambu-256",
    "grain128": "grain-128aead",
    "grain128aead": "grain-128aead",
    "sparkle": "esch256",
    "schwaemm": "schwaemm256-128",
    "xoodyak": "xoodyak",
    "elephant": "elephant",
    "photonbeetle": "photon-beetle",
    # Russian / Korean / Japanese / European Standards
    "grasshopper": "kuznyechik",
    "gost3412": "kuznyechik",
    "gostr3412": "kuznyechik",
    "gost28147": "magma",
    "gost3411": "streebog",
    "gostr3411": "streebog",
    "belt": "belt",
    "stb3410131": "belt",
    # ZK / Arithmetization-Oriented
    "poseidon2hash": "poseidon2",
    "poseidonhash": "poseidon",
    "mimchash": "mimc",
    "griffinhash": "griffin",
    "anemoihash": "anemoi",
    "reinforcedconcrete": "reinforced-concrete",
    "argon2id": "argon2",
    "rfc9106": "argon2",
}


# ---------------------------------------------------------------------------
# 3. Exact Solver-Registry -> Cipher-Slug Mapping Helpers
# ---------------------------------------------------------------------------

_SBOX_TO_SLUGS: Dict[str, Tuple[str, ...]] = {
    "aes": ("aes",),
    "anubis": ("anubis",),
    "aria_s1": ("aria",),
    "aria_s2": ("aria",),
    "aria_x1": ("aria",),
    "aria_x2": ("aria",),
    "belt": ("belt",),
    "clefia_s0": ("clefia",),
    "clefia_s1": ("clefia",),
    "khazad": ("khazad",),
    "kuznyechik": ("kuznyechik",),
    "md2_pi": ("md2",),
    "monolith8": ("monolith",),
    "qarma128_s0": ("qarma128",),
    "rc2_pi": ("rc2",),
    "safer_exp": ("safer",),
    "safer_log": ("safer",),
    "skinny8": ("skinny",),
    "skipjack": ("skipjack",),
    "sm4": ("sm4",),
    "snow3g_s2": ("snow-3g",),
    "streebog": ("streebog",),
    "tip5": ("tip5",),
    "twofish_q0": ("twofish",),
    "twofish_q1": ("twofish",),
    "whirlpool": ("whirlpool",),
    "zuc_s0": ("zuc", "zuc-256"),
    "zuc_s1": ("zuc", "zuc-256"),
}

_DAG_EXPLICIT_MAP: Dict[str, str] = {
    "ascon": "ascon-slice",
    "ascon-aead128": "ascon-slice",
    "ascon-80pq": "ascon-slice",
    "blake3": "blake3-g",
    "chacha20": "chacha-qr",
    "chacha12": "chacha-qr",
    "chacha8": "chacha-qr",
    "chacha20-poly1305": "chacha-qr",
    "cham": "cham64",
    "chichi": "chichi-slice",
    "chilow": "chilow-32",
    "lblock": "lblock-feistel",
    "mibs": "mibs-feistel",
    "piccolo": "piccolo-gfn",
    "salsa20": "salsa20-qr",
    "salsa20-12": "salsa20-qr",
    "salsa20-8": "salsa20-qr",
    "simeck": "simeck32",
    "simon": "simon32",
    "siphash": "sipround-32",
    "speck": "speck32",
    "tinyjambu": "tinyjambu-step",
    "tinyjambu-256": "tinyjambu-step",
    "twine": "twine-feistel",
    "vistrutah": "vistrutah-slice",
    "warp": "warp-gfn",
    "xoodoo": "xoodoo-slice",
}

_TWEAKEY_EXPLICIT_MAP: Dict[str, str] = {
    "deoxys-bc": "deoxys",
    "deoxys-i": "deoxys",
    "deoxys-ii": "deoxys",
    "kiasu-bc": "kiasu",
    "romulus": "romulus",
    "romulus-m": "romulus",
    "qarmav2-128": "qarmav2",
}

_QUANTUM_EXPLICIT_MAP: Dict[str, Tuple[str, ...]] = {
    "aegis-128x4": ("aegis-128x4",),
    "aes": ("aes-128", "aes-192", "aes-256"),
    "aes-256-gcm": ("aes-256",),
    "aes-gcm-siv-256": ("aes-256-gcm-siv",),
    "ascon": ("ascon-128",),
    "ascon-aead128": ("ascon-128",),
    "ascon-80pq": ("ascon-80pq",),
    "chacha20": ("chacha20",),
    "chacha20-poly1305": ("chacha20",),
    "colm": ("colm-128",),
    "esch256": ("esch256",),
    "gift": ("gift-128",),
    "hctr2-256": ("hctr2-256",),
    "isap-k-128a": ("isap-k-128a",),
    "present": ("present-80", "present-128"),
    "qarmav2-128": ("qarmav2-128",),
    "saturnin": ("saturnin-256",),
    "sha256": ("sha256",),
    "sha3": ("sha3-256",),
    "skinny": ("skinny-128-128",),
    "sm4": ("sm4",),
    "snow-vi": ("snow-vi",),
    "tinyjambu-256": ("tinyjambu-256",),
    "vistrutah": ("vistrutah-256",),
}


def _collect_solver_registries() -> Dict[str, Any]:
    """Load exact live solver keys directly from the analysis modules."""
    from .analysis import (
        cipher_ir,
        impossible_zc_analyzer,
        key_recovery_stitcher,
        quantum_analyzer,
        sbox_analyzer,
        spn_ciphers,
        tweakey_analyzer,
    )
    from . import ciphers as ciphers_mod

    supported_ciphers = set(ciphers_mod.supported())
    spn_keys = set(spn_ciphers.ALL_SPN_SPECS.keys())
    sbox_keys = set(sbox_analyzer.builtin_8bit_sboxes().keys())
    dag_keys = set(cipher_ir.list_preset_dags())
    kr_keys = set(key_recovery_stitcher.ALL_STITCH_CIPHERS.keys())
    tweakey_keys = set(tweakey_analyzer.TWEAKEY_SPECS.keys())
    iz_spn_keys = set(impossible_zc_analyzer.SPN_TRUNCATED_SPECS.keys())
    iz_gfn_keys = set(impossible_zc_analyzer._gfn_specs().keys())
    quantum_keys = set(quantum_analyzer.QUANTUM_CIRCUIT_PROFILES.keys())

    # Invert S-box map -> slug -> list of sbox names
    slug_to_sboxes: Dict[str, List[str]] = {}
    for sk, slugs in _SBOX_TO_SLUGS.items():
        if sk not in sbox_keys:
            continue
        for sl in slugs:
            slug_to_sboxes.setdefault(sl, []).append(sk)
    for sl in slug_to_sboxes:
        slug_to_sboxes[sl] = sorted(slug_to_sboxes[sl])

    # Invert curated aliases -> slug -> list of aliases
    slug_to_aliases: Dict[str, List[str]] = {}
    for alias, target in CURATED_ALIASES.items():
        slug_to_aliases.setdefault(target, []).append(alias)
    for sl in slug_to_aliases:
        slug_to_aliases[sl] = sorted(set(slug_to_aliases[sl]))

    return {
        "supported_ciphers": supported_ciphers,
        "spn_keys": spn_keys,
        "slug_to_sboxes": slug_to_sboxes,
        "dag_keys": dag_keys,
        "kr_keys": kr_keys,
        "tweakey_keys": tweakey_keys,
        "iz_spn_keys": iz_spn_keys,
        "iz_gfn_keys": iz_gfn_keys,
        "quantum_keys": quantum_keys,
        "slug_to_aliases": slug_to_aliases,
    }


def _compute_cipher_capabilities(
    slug: str,
    regs: Dict[str, Any],
) -> Tuple[List[str], Dict[str, Any]]:
    """Compute exact supported solver IDs and registry keys for one cipher slug."""
    solvers: List[str] = []
    keys: Dict[str, Any] = {}

    if slug in regs["supported_ciphers"]:
        solvers.extend(["kat_verify", "playground_avalanche"])
    solvers.append("dossier")

    if slug in regs["spn_keys"]:
        solvers.extend(["spn_cpsat", "spn_sandwich_bct_dlct"])
        keys["spn"] = slug

    sboxes = regs["slug_to_sboxes"].get(slug)
    if sboxes:
        solvers.append("sbox_8bit_fwht")
        keys["sbox_8bit"] = sboxes

    dag_preset = slug if slug in regs["dag_keys"] else _DAG_EXPLICIT_MAP.get(slug)
    if dag_preset and dag_preset in regs["dag_keys"]:
        solvers.extend(["cipher_dag", "formal_export_4fmt"])
        keys["dag_preset"] = dag_preset

    if slug in regs["kr_keys"]:
        solvers.append("key_recovery_stitcher")
        keys["kr"] = slug

    tk_key = slug if slug in regs["tweakey_keys"] else _TWEAKEY_EXPLICIT_MAP.get(slug)
    if tk_key and tk_key in regs["tweakey_keys"]:
        solvers.append("tweakey_cpsat")
        keys["tweakey"] = tk_key

    iz_spn = slug if slug in regs["iz_spn_keys"] else None
    iz_gfn = slug if slug in regs["iz_gfn_keys"] else None
    if iz_spn or iz_gfn:
        solvers.append("impossible_zc")
        if iz_spn:
            keys["iz_spn"] = iz_spn
        if iz_gfn:
            keys["iz_gfn"] = iz_gfn

    q_list = list(_QUANTUM_EXPLICIT_MAP.get(slug, ()))
    if not q_list and slug in regs["quantum_keys"]:
        q_list = [slug]
    q_list = [q for q in q_list if q in regs["quantum_keys"]]
    if q_list:
        solvers.append("quantum_maxdepth")
        keys["quantum"] = q_list

    return solvers, keys


def _build_actions_payload(slug: str, solvers: Sequence[str], keys: Dict[str, Any]) -> Dict[str, Any]:
    """Generate machine-callable Web, API, CLI, MCP, and Agent actions for a cipher."""
    web_urls: Dict[str, str] = {
        "detail": f"/ciphers/{slug}",
        "dossier": f"/ciphers/{slug}/dossier",
        "playground": f"/playground?cipher={slug}",
        "auto_analyze": f"/auto-analyze?cipher={slug}",
        "compare": f"/compare?c={slug}",
    }
    if "spn_cpsat" in solvers:
        web_urls["spn_lab"] = "/workbench"
    if "sbox_8bit_fwht" in solvers:
        web_urls["sbox_explorer"] = "/sbox-explorer"
    if "cipher_dag" in solvers:
        web_urls["formal_studio"] = "/formal-studio"
    if "key_recovery_stitcher" in solvers:
        web_urls["key_recovery_lab"] = "/key-recovery-lab"
    if "tweakey_cpsat" in solvers:
        web_urls["tweakey_explorer"] = "/tweakey-explorer"
    if "impossible_zc" in solvers:
        web_urls["impossible_zc_studio"] = "/formal-studio"
    if "quantum_maxdepth" in solvers:
        web_urls["quantum_lab"] = "/quantum-lab"

    api_urls = {
        "manifest": f"/api/kb/cipher/{slug}/manifest",
        "migration": f"/api/kb/migration/{slug}",
        "dossier_json": f"/api/ciphers/{slug}/dossier",
        "dossier_md": f"/api/ciphers/{slug}/dossier.md",
        "dossier_tex": f"/api/ciphers/{slug}/dossier.tex",
        "playground": "/api/playground/run",
        "auto_analyze": "/api/auto-analyze",
    }

    cli_cmds = [
        f"symagent auto {slug}",
        f"symagent playground {slug}",
        f"symagent dossier {slug}",
        f"symagent verify {slug}",
    ]
    if "key_recovery_stitcher" in solvers:
        cli_cmds.append(f"symagent key-recovery --cipher {keys.get('kr', slug)}")

    agent_tools: List[str] = []
    mcp_tools: List[str] = []
    for sid in solvers:
        meta = SOLVER_META_BY_ID.get(sid)
        if not meta:
            continue
        at = meta.get("agent_tool")
        mt = meta.get("mcp_tool")
        if at and at not in agent_tools:
            agent_tools.append(at)
        if mt and mt not in mcp_tools:
            mcp_tools.append(mt)
    if "auto_analyze_cipher" not in agent_tools:
        agent_tools.insert(0, "auto_analyze_cipher")
    if "symagent_auto_analyze" not in mcp_tools:
        mcp_tools.insert(0, "symagent_auto_analyze")

    return {
        "web": web_urls,
        "api": api_urls,
        "cli": cli_cmds,
        "agent_tools": agent_tools,
        "mcp_tools": mcp_tools,
    }


def _infer_max_key_bits(
    cipher_row: Dict[str, Any],
    variant_key_bits: Sequence[int],
    kat_digest_bits: Optional[int],
) -> Optional[int]:
    vals = [int(v) for v in variant_key_bits if v is not None and int(v) > 0]
    if vals:
        return max(vals)
    kb = cipher_row.get("key_bits")
    if isinstance(kb, int) and kb > 0:
        return kb
    if isinstance(kb, str):
        nums = [int(m) for m in re.findall(r"\d+", kb)]
        if nums:
            return max(nums)
    if kat_digest_bits and kat_digest_bits > 0:
        return kat_digest_bits
    bb = cipher_row.get("block_bits")
    if isinstance(bb, int) and bb >= 128:
        return bb
    return None


def _is_blackbox_single_key_attack(attack_type: Optional[str], model: Optional[str]) -> bool:
    """Return True iff the attack record is a standard single-key black-box cryptanalysis attack."""
    mt = str(model or "").lower()
    at = str(attack_type or "").lower()
    non_std_models = (
        "related", "weak", "fault", "side-channel", "white-box", "whitebox",
        "chosen-key", "known-key", "nonce", "committing", "free-start",
        "quantum", "multi-user", "multi-key",
    )
    non_std_types = (
        "biclique", "white-box", "whitebox", "fault", "dfa", "dpa", "cpa-",
        "side-channel", "cache", "timing", "related", "committing",
        "nonce-reuse", "padding-oracle", "birthday-", "provable-",
        "multi-user", "mode-audit", "mode-attack", "quantum-", "forgery",
    )
    if any(k in mt for k in non_std_models):
        return False
    if any(k in at for k in non_std_types):
        return False
    return True


def rebuild_cipher_action_index(conn: sqlite3.Connection) -> int:
    """Rebuild `cipher_action_index` across all ciphers in SQLite."""
    regs = _collect_solver_registries()

    cipher_rows = [dict(r) for r in query(conn, "SELECT * FROM ciphers ORDER BY slug")]
    if not cipher_rows:
        return 0

    # Aggregate variants max key bits
    var_keys: Dict[str, List[int]] = {}
    for vr in query(conn, "SELECT cipher_slug, key_bits FROM cipher_variants"):
        if vr["key_bits"] is not None:
            var_keys.setdefault(str(vr["cipher_slug"]), []).append(int(vr["key_bits"]))

    # Aggregate KAT output hex lengths for hash digest bit inference
    kat_bits: Dict[str, int] = {}
    for tr in query(conn, "SELECT cipher_slug, MAX(LENGTH(ciphertext_hex)) AS mlen FROM test_vectors GROUP BY cipher_slug"):
        if tr["mlen"]:
            kat_bits[str(tr["cipher_slug"])] = int(tr["mlen"]) * 4

    # Group all attacks by cipher for variant-aligned black-box security margin computation
    attacks_by_cipher: Dict[str, List[Dict[str, Any]]] = {}
    for ar in query(
        conn,
        "SELECT cipher_slug, rounds_broken, distinguisher_rounds, total_rounds, attack_type, model "
        "FROM attacks",
    ):
        attacks_by_cipher.setdefault(str(ar["cipher_slug"]), []).append(dict(ar))

    now = utcnow()
    conn.execute("DELETE FROM cipher_action_index")
    inserted = 0
    for row in cipher_rows:
        slug = str(row["slug"])
        enr = _lifecycle.enrich_cipher_row(row)
        status = str(enr.get("lifecycle_status") or "academic")
        rounds = int(row["rounds"]) if row.get("rounds") else None

        atk_list = attacks_by_cipher.get(slug, [])
        bb_rows = [a for a in atk_list if _is_blackbox_single_key_attack(a.get("attack_type"), a.get("model"))]
        # For deprecated ciphers, include all attack models (practical breaks / collisions / forgeries).
        # For active ciphers, evaluate black-box single-key cryptanalytic margin using each row's own total_rounds
        # so multi-variant rows (e.g. AES-256 14r) never distort AES-128 (10r) into 14/10r = 0.0%.
        pool = atk_list if status == "deprecated" else bb_rows
        br: Optional[int] = None
        margin_pct: Optional[float] = None
        best_ratio = -1.0
        for a in pool:
            r_hit = int(a.get("rounds_broken") or a.get("distinguisher_rounds") or 0)
            eff_tot = int(a.get("total_rounds") or rounds or 0)
            if r_hit <= 0 or eff_tot <= 0:
                continue
            r_clamped = min(r_hit, eff_tot)
            ratio = r_clamped / float(eff_tot)
            if ratio > best_ratio or (ratio == best_ratio and (br is None or r_clamped > br)):
                best_ratio = ratio
                br = r_clamped
                margin_pct = round(max(0.0, (eff_tot - r_clamped) * 100.0 / eff_tot), 1)
        if margin_pct is None and rounds and rounds > 0:
            margin_pct = 0.0 if status == "deprecated" else 100.0

        max_kb = _infer_max_key_bits(row, var_keys.get(slug, []), kat_bits.get(slug))
        fam = str(row.get("family") or "")
        # Post-quantum readiness: >=256-bit key/digest and NOT deprecated
        pq_ready = 1 if (status != "deprecated" and max_kb is not None and max_kb >= 256) else 0

        solvers, solver_keys = _compute_cipher_capabilities(slug, regs)
        aliases = regs["slug_to_aliases"].get(slug, [])
        actions = _build_actions_payload(slug, solvers, solver_keys)

        conn.execute(
            """INSERT INTO cipher_action_index(
                   cipher_slug, name, family, lifecycle_status,
                   block_bits, key_bits_max, rounds, best_attack_rounds,
                   safety_margin_pct, pq_ready, solver_count,
                   solvers_json, solver_keys_json, aliases_json, actions_json, updated_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                slug,
                str(row.get("name") or slug),
                fam,
                status,
                int(row["block_bits"]) if row.get("block_bits") else None,
                max_kb,
                rounds,
                br,
                margin_pct,
                pq_ready,
                len(solvers),
                jdump(solvers),
                jdump(solver_keys),
                jdump(aliases),
                jdump(actions),
                now,
            ),
        )
        inserted += 1
    return inserted


def ensure_action_index(conn: sqlite3.Connection) -> int:
    """Ensure `cipher_action_index` is populated and aligned with `ciphers`."""
    try:
        n_ciphers = int(conn.execute("SELECT COUNT(*) FROM ciphers").fetchone()[0])
        n_index = int(conn.execute("SELECT COUNT(*) FROM cipher_action_index").fetchone()[0])
    except sqlite3.OperationalError:
        from .db import SCHEMA
        conn.executescript(SCHEMA)
        n_ciphers = int(conn.execute("SELECT COUNT(*) FROM ciphers").fetchone()[0])
        n_index = 0
    if n_ciphers > 0 and n_index != n_ciphers:
        with conn:
            return rebuild_cipher_action_index(conn)
    return n_index


# ---------------------------------------------------------------------------
# 4. Alias & Fuzzy Cipher Resolver
# ---------------------------------------------------------------------------

def resolve_cipher_slug(conn: sqlite3.Connection, raw_query: str) -> Dict[str, Any]:
    """Resolve any cipher slug, Chinese name, standard ID, variant, or typo to a canonical slug."""
    raw = str(raw_query or "").strip()
    if not raw:
        return {"ok": False, "query": raw, "slug": None, "error": "empty query", "candidates": []}

    rows = [dict(r) for r in query(conn, "SELECT slug, name, family, lifecycle_status FROM ciphers")]
    by_slug = {str(r["slug"]).lower(): r for r in rows}
    norm_to_slug: Dict[str, str] = {}
    name_norm_to_slug: Dict[str, str] = {}
    for r in rows:
        sl = str(r["slug"])
        norm_to_slug[_norm_token(sl)] = sl
        name_norm_to_slug[_norm_token(str(r.get("name") or sl))] = sl

    q_lower = raw.lower()
    q_norm = _norm_token(raw)

    def _hit(slug: str, match_type: str, confidence: float, candidates: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        row = by_slug.get(slug.lower())
        enr = _lifecycle.enrich_cipher_row(dict(row)) if row else {}
        return {
            "ok": True,
            "query": raw,
            "slug": row["slug"] if row else slug,
            "name": row["name"] if row else slug,
            "family": row["family"] if row else "",
            "lifecycle_status": enr.get("lifecycle_status", "academic"),
            "lifecycle_badge": enr.get("lifecycle_badge", "🔬 学术"),
            "match_type": match_type,
            "confidence": confidence,
            "candidates": candidates or [],
        }

    # 1. Exact slug
    if q_lower in by_slug:
        return _hit(by_slug[q_lower]["slug"], "exact_slug", 1.0)

    # 2. Curated alias (Chinese, standard ID, shorthand)
    alias_target = CURATED_ALIASES.get(q_norm) or CURATED_ALIASES.get(q_lower)
    if alias_target and alias_target.lower() in by_slug:
        return _hit(by_slug[alias_target.lower()]["slug"], "alias", 0.98)

    # 3. Normalized slug or exact cipher name
    if q_norm in norm_to_slug:
        return _hit(norm_to_slug[q_norm], "normalized_slug", 0.97)
    if q_norm in name_norm_to_slug:
        return _hit(name_norm_to_slug[q_norm], "exact_name", 0.96)

    # 4. Exact variant match in cipher_variants
    for vr in query(conn, "SELECT cipher_slug, name FROM cipher_variants"):
        if _norm_token(str(vr["name"] or "")) == q_norm:
            return _hit(str(vr["cipher_slug"]), "variant", 0.94)

    # 5. Standard ID match (e.g. "ISO/IEC 29192-2", "RFC 8439")
    for sr in query(conn, "SELECT standard_id, algorithms FROM standards WHERE standard_id IS NOT NULL"):
        sid_norm = _norm_token(str(sr["standard_id"] or ""))
        if sid_norm and (sid_norm == q_norm or (len(q_norm) >= 5 and q_norm in sid_norm)):
            raw_algs = str(sr["algorithms"] or "")
            for alg in re.split(r"[,;/|]+", raw_algs):
                alg_norm = _norm_token(alg)
                if not alg_norm:
                    continue
                if alg_norm in norm_to_slug:
                    return _hit(norm_to_slug[alg_norm], "standard_id", 0.92)
                if alg_norm in name_norm_to_slug:
                    return _hit(name_norm_to_slug[alg_norm], "standard_id", 0.92)
                if alg_norm in CURATED_ALIASES and CURATED_ALIASES[alg_norm] in by_slug:
                    return _hit(CURATED_ALIASES[alg_norm], "standard_id", 0.90)

    # 6. Prefix / substring match across slug & name
    prefix_hits: List[Dict[str, Any]] = []
    sub_hits: List[Dict[str, Any]] = []
    for r in rows:
        sl = str(r["slug"])
        nm = str(r.get("name") or sl)
        sl_n = _norm_token(sl)
        nm_n = _norm_token(nm)
        if sl_n.startswith(q_norm) or nm_n.startswith(q_norm):
            prefix_hits.append(r)
        elif len(q_norm) >= 2 and (q_norm in sl_n or q_norm in nm_n):
            sub_hits.append(r)

    ranked = sorted(prefix_hits, key=lambda x: (len(str(x["slug"])), str(x["slug"]))) + sorted(
        sub_hits, key=lambda x: (len(str(x["slug"])), str(x["slug"]))
    )
    if ranked:
        top = ranked[0]
        cands = [
            {
                "slug": r["slug"],
                "name": r["name"],
                "family": r["family"],
                "lifecycle_badge": _lifecycle.enrich_cipher_row(dict(r))["lifecycle_badge"],
            }
            for r in ranked[:6]
        ]
        conf = 0.88 if prefix_hits else 0.78
        return _hit(str(top["slug"]), "prefix" if prefix_hits else "substring", conf, candidates=cands)

    # 7. Fuzzy typo suggestion (SequenceMatcher over slugs + aliases)
    pool = list(norm_to_slug.keys()) + list(CURATED_ALIASES.keys())
    close = difflib.get_close_matches(q_norm, pool, n=5, cutoff=0.6)
    suggestions: List[Dict[str, Any]] = []
    seen: set = set()
    for token in close:
        sl = norm_to_slug.get(token) or CURATED_ALIASES.get(token)
        if sl and sl not in seen and sl.lower() in by_slug:
            seen.add(sl)
            r = by_slug[sl.lower()]
            suggestions.append({
                "slug": r["slug"],
                "name": r["name"],
                "family": r["family"],
                "lifecycle_badge": _lifecycle.enrich_cipher_row(dict(r))["lifecycle_badge"],
            })

    return {
        "ok": False,
        "query": raw,
        "slug": None,
        "error": f"未找到与 '{raw}' 匹配的密码算法",
        "candidates": suggestions,
    }


# ---------------------------------------------------------------------------
# 5. Deprecated / Legacy Migration Advisor
# ---------------------------------------------------------------------------

CURATED_MIGRATIONS: Dict[str, Tuple[str, ...]] = {
    # Legacy / Broken 64-bit block ciphers
    "des": ("aes", "sm4", "aes-gcm", "chacha20-poly1305"),
    "des-cbc": ("aes-gcm", "aes-256-gcm", "aes-gcm-siv", "chacha20-poly1305"),
    "desx": ("aes", "aes-256-gcm", "sm4", "chacha20-poly1305"),
    "3des": ("aes", "aes-256-gcm", "sm4", "chacha20-poly1305"),
    "3des-cbc": ("aes-gcm", "aes-256-gcm", "aes-gcm-siv", "chacha20-poly1305"),
    "cmac-tdes": ("aes-cmac", "aes-256-cmac", "kmac", "hmac-sha256"),
    "blowfish": ("aes", "twofish", "sm4", "chacha20-poly1305"),
    "blowfish-cbc": ("aes-gcm", "aes-256-gcm", "chacha20-poly1305"),
    "blowfish-ctr": ("aes-ctr", "aes-256-ctr", "chacha20"),
    "idea": ("aes", "sm4", "aes-gcm", "chacha20-poly1305"),
    "idea-cbc": ("aes-gcm", "aes-256-gcm", "chacha20-poly1305"),
    "cast128": ("aes", "sm4", "camellia", "aes-gcm"),
    "rc2": ("aes", "sm4", "aes-gcm", "chacha20-poly1305"),
    "feal": ("aes", "present", "sm4", "gift"),
    "skipjack": ("aes", "sm4", "present", "skinny"),
    "tea": ("aes", "speck", "xtea", "chacha20"),
    "xxtea": ("aes", "speck", "chacha20", "sm4"),
    "misty1": ("aes", "camellia", "sm4", "aria"),
    "printcipher": ("present", "gift", "skinny", "ascon-aead128"),
    "shacal1": ("aes", "sm4", "shacal2", "camellia"),
    # Broken Hashes / MAC / KDF
    "md2": ("sha256", "sha3", "blake3", "sm3"),
    "md4": ("sha256", "sha3", "blake3", "sm3"),
    "md5": ("sha256", "sha3", "blake3", "sm3"),
    "sha1": ("sha256", "sha3", "blake3", "sm3"),
    "ripemd128": ("sha256", "sha3", "blake3", "sm3"),
    "gimli": ("ascon-hash256", "sha3", "blake3", "xoodyak"),
    "hmac-md5": ("hmac-sha256", "hmac-sha3", "hmac-sm3", "kmac"),
    "hmac-sha1": ("hmac-sha256", "hmac-sha3", "hmac-sm3", "kmac"),
    "hkdf-sha1": ("hkdf-sha256", "hkdf-sha3-256", "hkdf-sm3", "blake3-kdf"),
    "pbkdf2-sha1": ("argon2", "pbkdf2-sha256", "scrypt", "pbkdf2-sha512"),
    # Broken Stream / 3G / Lightweight
    "rc4": ("chacha20", "chacha20-poly1305", "xchacha20-poly1305", "aes-ctr"),
    "spritz": ("chacha20", "chacha20-poly1305", "aes-ctr", "ascon-aead128"),
    "salsa20-8": ("chacha20", "chacha20-poly1305", "xchacha20-poly1305"),
    "kasumi": ("snow-3g", "snow-v", "zuc", "zuc-256"),
    "kasumi-f9": ("zuc-eia3", "snow-3g-uia2", "aes-cmac"),
    "snow-2": ("snow-3g", "snow-v", "snow-vi", "zuc-256"),
    "grain-v1": ("grain-128aead", "ascon-aead128", "chacha20-poly1305"),
    "chaskey-8": ("chaskey", "siphash", "aes-cmac", "kmac"),
    # Broken / Withdrawn Modes & AEAD
    "aes-ocb1": ("ocb3", "aes-gcm", "aes-gcm-siv", "ascon-aead128"),
    "aes-ocb2": ("ocb3", "aes-gcm", "aes-gcm-siv", "ascon-aead128"),
    "morus": ("aegis-128x4", "aes-gcm", "aes-gcm-siv", "ascon-aead128"),
    "aes-ff3-1": ("aes-ff1", "aes-gcm-siv", "aes-gcm"),
    "aes-pcbc": ("aes-gcm", "aes-256-gcm", "aes-gcm-siv"),
    "aes-ige": ("aes-gcm", "aes-256-gcm", "aes-xts"),
    "aes-cbc-mac": ("aes-cmac", "aes-256-cmac", "kmac", "aes-gmac"),
}


def recommend_cipher_migration(
    conn: sqlite3.Connection,
    slug_or_alias: str,
    *,
    limit: int = 4,
) -> Dict[str, Any]:
    """Recommend modern `common` / `hot` replacement ciphers for a deprecated or legacy primitive."""
    ensure_action_index(conn)
    res = resolve_cipher_slug(conn, slug_or_alias)
    if not res.get("ok"):
        return {"ok": False, "query": slug_or_alias, "error": res.get("error"), "candidates": res.get("candidates", [])}

    slug = str(res["slug"])
    row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
    if not row:
        return {"ok": False, "query": slug_or_alias, "error": f"cipher not found: {slug}"}
    cipher = _lifecycle.enrich_cipher_row(dict(row))
    status = str(cipher["lifecycle_status"])
    needs_migration = status in ("deprecated", "legacy")

    idx_rows = {
        str(r["cipher_slug"]): dict(r)
        for r in query(conn, "SELECT * FROM cipher_action_index")
    }
    cur_idx = idx_rows.get(slug, {})
    cur_family = str(cipher.get("family") or "")

    rec_slugs: List[str] = []
    for s in CURATED_MIGRATIONS.get(slug, ()):
        if s in idx_rows and s != slug and s not in rec_slugs:
            rec_slugs.append(s)

    # Family-aware automatic fallback when curated map doesn't cover `limit` entries
    if len(rec_slugs) < limit:
        candidates = [
            r for sl, r in idx_rows.items()
            if sl != slug
            and sl not in rec_slugs
            and r.get("lifecycle_status") in ("common", "hot")
            and (not cur_family or r.get("family") == cur_family)
        ]
        candidates.sort(
            key=lambda x: (
                0 if x.get("lifecycle_status") == "common" else 1,
                -int(x.get("pq_ready") or 0),
                -float(x.get("safety_margin_pct") or 0.0),
                -int(x.get("solver_count") or 0),
                str(x.get("cipher_slug")),
            )
        )
        for c in candidates:
            rec_slugs.append(str(c["cipher_slug"]))
            if len(rec_slugs) >= limit:
                break

    # Cross-family production fallback (e.g. niche family with no common/hot peers)
    if len(rec_slugs) < limit:
        for fallback in ("aes-256-gcm", "aes-gcm-siv", "chacha20-poly1305", "ascon-aead128", "sm4"):
            if fallback in idx_rows and fallback != slug and fallback not in rec_slugs:
                rec_slugs.append(fallback)
                if len(rec_slugs) >= limit:
                    break

    rec_slugs = rec_slugs[:limit]
    recommendations: List[Dict[str, Any]] = []
    for sl in rec_slugs:
        c_row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (sl,))
        if not c_row:
            continue
        ce = _lifecycle.enrich_cipher_row(dict(c_row))
        ci = idx_rows.get(sl, {})
        solvers = jload(ci.get("solvers_json"), [])
        reason_parts: List[str] = []
        if ce["lifecycle_status"] == "common":
            reason_parts.append("现行主流生产标准")
        elif ce["lifecycle_status"] == "hot":
            reason_parts.append("前沿/新一代高安全推荐")
        if ci.get("pq_ready"):
            reason_parts.append("支持 256-bit 抗量子安全")
        if ci.get("safety_margin_pct") is not None:
            reason_parts.append(f"安全裕度 {ci['safety_margin_pct']}%")
        if len(solvers) >= 5:
            reason_parts.append(f"内置 {len(solvers)} 个可执行求解/分析引擎")
        recommendations.append({
            "slug": sl,
            "name": ce["name"],
            "family": ce.get("family") or "",
            "lifecycle_status": ce["lifecycle_status"],
            "lifecycle_badge": ce["lifecycle_badge"],
            "lifecycle_css": ce["lifecycle_css"],
            "lifecycle_note": ce.get("lifecycle_note") or "",
            "key_bits_max": ci.get("key_bits_max"),
            "block_bits": ci.get("block_bits"),
            "rounds": ci.get("rounds"),
            "safety_margin_pct": ci.get("safety_margin_pct"),
            "pq_ready": bool(ci.get("pq_ready")),
            "solver_count": len(solvers),
            "reason": " · ".join(reason_parts),
            "url": f"/ciphers/{sl}",
            "auto_analyze_url": f"/auto-analyze?cipher={sl}",
        })

    compare_slugs = [slug] + [r["slug"] for r in recommendations[:3]]
    compare_url = "/compare?" + "&".join(f"c={s}" for s in compare_slugs)

    urgency = "critical" if status == "deprecated" else ("recommended" if status == "legacy" else "none")
    headline = (
        f"⛔ {cipher['name']} 已废弃/破译，强烈建议立即迁移"
        if status == "deprecated"
        else (
            f"🕰️ {cipher['name']} 属于历史遗留算法，新系统建议升级至现代标准"
            if status == "legacy"
            else f"{cipher['lifecycle_badge']} {cipher['name']} 当前处于活跃状态，无需强制迁移"
        )
    )

    return {
        "ok": True,
        "cipher": {
            "slug": slug,
            "name": cipher["name"],
            "family": cur_family,
            "lifecycle_status": status,
            "lifecycle_badge": cipher["lifecycle_badge"],
            "lifecycle_css": cipher["lifecycle_css"],
            "lifecycle_note": cipher.get("lifecycle_note") or "",
            "safety_margin_pct": cur_idx.get("safety_margin_pct"),
        },
        "needs_migration": needs_migration,
        "urgency": urgency,
        "headline": headline,
        "recommendations": recommendations,
        "compare_url": compare_url,
    }


# ---------------------------------------------------------------------------
# 6. Cipher Machine-Callable Manifest & Multi-Dimensional Smart Picker
# ---------------------------------------------------------------------------

def get_cipher_manifest(conn: sqlite3.Connection, slug_or_alias: str) -> Dict[str, Any]:
    """Return full machine-callable manifest for any cipher slug or alias."""
    ensure_action_index(conn)
    res = resolve_cipher_slug(conn, slug_or_alias)
    if not res.get("ok"):
        return {
            "ok": False,
            "query": slug_or_alias,
            "error": res.get("error"),
            "candidates": res.get("candidates", []),
        }

    slug = str(res["slug"])
    c_row = query_one(conn, "SELECT * FROM ciphers WHERE slug=?", (slug,))
    idx_row = query_one(conn, "SELECT * FROM cipher_action_index WHERE cipher_slug=?", (slug,))
    if not c_row or not idx_row:
        return {"ok": False, "query": slug_or_alias, "error": f"manifest unavailable for {slug}"}

    cipher = _lifecycle.enrich_cipher_row(dict(c_row))
    solvers_ids: List[str] = jload(idx_row["solvers_json"], [])
    solver_keys: Dict[str, Any] = jload(idx_row["solver_keys_json"], {})
    aliases: List[str] = jload(idx_row["aliases_json"], [])
    actions: Dict[str, Any] = jload(idx_row["actions_json"], {})

    solvers_detail: List[Dict[str, Any]] = []
    for sid in solvers_ids:
        meta = dict(SOLVER_META_BY_ID.get(sid, {"id": sid, "label_zh": sid, "badge": sid}))
        # Bind concrete CLI command using real solver keys
        cli_tpl = str(meta.get("cli_template") or "")
        if cli_tpl:
            fmt_ctx = {
                "slug": slug,
                "sbox_key": (solver_keys.get("sbox_8bit") or [slug])[0],
                "dag_preset": solver_keys.get("dag_preset", slug),
                "kr_key": solver_keys.get("kr", slug),
                "tweakey_key": solver_keys.get("tweakey", slug),
                "iz_key": solver_keys.get("iz_spn") or solver_keys.get("iz_gfn") or slug,
                "quantum_key": (solver_keys.get("quantum") or [slug])[0],
            }
            meta["cli"] = cli_tpl.format(**fmt_ctx)
        web_tpl = str(meta.get("web_template") or "")
        if web_tpl:
            meta["web"] = web_tpl.format(slug=slug)
        solvers_detail.append(meta)

    migration = (
        recommend_cipher_migration(conn, slug, limit=4)
        if cipher["lifecycle_status"] in ("deprecated", "legacy")
        else None
    )

    return {
        "ok": True,
        "query": slug_or_alias,
        "resolved": res,
        "cipher": {
            "slug": slug,
            "name": cipher["name"],
            "family": cipher.get("family") or "",
            "structure": cipher.get("structure") or "",
            "standard": cipher.get("standard") or "",
            "year": cipher.get("year"),
            "block_bits": idx_row["block_bits"],
            "key_bits_max": idx_row["key_bits_max"],
            "rounds": idx_row["rounds"],
            "best_attack_rounds": idx_row["best_attack_rounds"],
            "safety_margin_pct": idx_row["safety_margin_pct"],
            "pq_ready": bool(idx_row["pq_ready"]),
            "lifecycle_status": cipher["lifecycle_status"],
            "lifecycle_badge": cipher["lifecycle_badge"],
            "lifecycle_css": cipher["lifecycle_css"],
            "lifecycle_note": cipher.get("lifecycle_note") or "",
        },
        "solver_count": len(solvers_ids),
        "solver_ids": solvers_ids,
        "solvers": solvers_detail,
        "solver_keys": solver_keys,
        "aliases": aliases,
        "actions": actions,
        "migration": migration,
    }


def get_action_index_map(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    """Fast bulk load of `cipher_slug -> action index summary` for `/ciphers` & homepage."""
    ensure_action_index(conn)
    out: Dict[str, Dict[str, Any]] = {}
    for r in query(conn, "SELECT * FROM cipher_action_index"):
        solvers = jload(r["solvers_json"], [])
        out[str(r["cipher_slug"])] = {
            "slug": str(r["cipher_slug"]),
            "solver_count": int(r["solver_count"] or 0),
            "solvers": solvers,
            "solver_keys": jload(r["solver_keys_json"], {}),
            "key_bits_max": r["key_bits_max"],
            "safety_margin_pct": r["safety_margin_pct"],
            "best_attack_rounds": r["best_attack_rounds"],
            "pq_ready": bool(r["pq_ready"]),
        }
    return out


def summarize_solver_counts(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Return exact cipher counts for every solver in `SOLVER_CATALOG`."""
    idx_map = get_action_index_map(conn)
    counts: Dict[str, int] = {item["id"]: 0 for item in SOLVER_CATALOG}
    for rec in idx_map.values():
        for sid in rec["solvers"]:
            if sid in counts:
                counts[sid] += 1
    out: List[Dict[str, Any]] = []
    for item in SOLVER_CATALOG:
        row = dict(item)
        row["count"] = counts.get(item["id"], 0)
        out.append(row)
    return out


def smart_select_ciphers(
    conn: sqlite3.Connection,
    *,
    status: Optional[str] = None,
    family: Optional[str] = None,
    solver: Optional[str] = None,
    min_key_bits: Optional[int] = None,
    max_key_bits: Optional[int] = None,
    min_margin: Optional[float] = None,
    max_margin: Optional[float] = None,
    pq_ready: bool = False,
    query_text: Optional[str] = None,
    limit: int = 30,
) -> Dict[str, Any]:
    """Structured multi-facet picker over all 380 ciphers in `cipher_action_index`."""
    ensure_action_index(conn)
    rows = [dict(r) for r in query(conn, "SELECT * FROM cipher_action_index ORDER BY solver_count DESC, cipher_slug")]

    want_status = str(status or "").strip().lower()
    want_family = str(family or "").strip().lower()
    want_solver = str(solver or "").strip().lower()
    want_q = str(query_text or "").strip().lower()
    want_q_norm = _norm_token(want_q) if want_q else ""

    # If user gave an alias in query_text, resolve it as an extra boost match
    alias_slug = CURATED_ALIASES.get(want_q_norm) if want_q_norm else None

    matched: List[Dict[str, Any]] = []
    for r in rows:
        sl = str(r["cipher_slug"])
        st = str(r.get("lifecycle_status") or "academic")
        fam = str(r.get("family") or "")
        solvers = jload(r["solvers_json"], [])
        aliases = jload(r["aliases_json"], [])
        kb = r.get("key_bits_max")
        margin = r.get("safety_margin_pct")

        if want_status and st != want_status:
            continue
        if want_family and want_family not in fam.lower():
            continue
        if want_solver and want_solver not in solvers:
            continue
        if pq_ready and not int(r.get("pq_ready") or 0):
            continue
        if min_key_bits is not None and (kb is None or int(kb) < int(min_key_bits)):
            continue
        if max_key_bits is not None and (kb is None or int(kb) > int(max_key_bits)):
            continue
        if min_margin is not None and (margin is None or float(margin) < float(min_margin)):
            continue
        if max_margin is not None and (margin is None or float(margin) > float(max_margin)):
            continue
        if want_q:
            hay = " ".join([sl, str(r.get("name") or ""), fam, st, " ".join(aliases)]).lower()
            if want_q not in hay and (not alias_slug or sl != alias_slug):
                continue

        meta = _lifecycle.LIFECYCLE_META.get(st, _lifecycle.LIFECYCLE_META["academic"])
        matched.append({
            "slug": sl,
            "name": str(r.get("name") or sl),
            "family": fam,
            "lifecycle_status": st,
            "lifecycle_badge": meta["badge_text"],
            "lifecycle_css": meta["css_class"],
            "block_bits": r.get("block_bits"),
            "key_bits_max": kb,
            "rounds": r.get("rounds"),
            "best_attack_rounds": r.get("best_attack_rounds"),
            "safety_margin_pct": margin,
            "pq_ready": bool(r.get("pq_ready")),
            "solver_count": len(solvers),
            "solvers": solvers,
            "url": f"/ciphers/{sl}",
            "auto_analyze_url": f"/auto-analyze?cipher={sl}",
            "dossier_url": f"/ciphers/{sl}/dossier",
        })

    # Facets over the matched set
    status_counts: Dict[str, int] = {k: 0 for k in _lifecycle.LIFECYCLE_ORDER}
    family_counts: Dict[str, int] = {}
    solver_counts: Dict[str, int] = {}
    for m in matched:
        status_counts[m["lifecycle_status"]] = status_counts.get(m["lifecycle_status"], 0) + 1
        if m["family"]:
            family_counts[m["family"]] = family_counts.get(m["family"], 0) + 1
        for s in m["solvers"]:
            solver_counts[s] = solver_counts.get(s, 0) + 1

    # Prioritize exact alias match first, then solver richness + common/hot priority
    status_rank = {"common": 0, "hot": 1, "academic": 2, "legacy": 3, "deprecated": 4}
    matched.sort(
        key=lambda x: (
            0 if (alias_slug and x["slug"] == alias_slug) else 1,
            -x["solver_count"],
            status_rank.get(x["lifecycle_status"], 5),
            x["slug"],
        )
    )

    lim = max(1, min(int(limit or 30), 380))
    return {
        "ok": True,
        "total_matched": len(matched),
        "returned": min(len(matched), lim),
        "filters": {
            "status": want_status or None,
            "family": want_family or None,
            "solver": want_solver or None,
            "min_key_bits": min_key_bits,
            "max_key_bits": max_key_bits,
            "min_margin": min_margin,
            "max_margin": max_margin,
            "pq_ready": pq_ready,
            "query": want_q or None,
        },
        "facets": {
            "lifecycle": status_counts,
            "families": dict(sorted(family_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]),
            "solvers": solver_counts,
        },
        "items": matched[:lim],
    }


# ---------------------------------------------------------------------------
# 7. Universal One-Click Auto-Analyzer (Wave-54)
# ---------------------------------------------------------------------------

def _render_auto_analyze_markdown(report: Dict[str, Any]) -> str:
    c = report["cipher"]
    res = report["resolved"]
    verdict = report["verdict"]
    kat = report["kat_summary"]
    pg = report["playground_summary"]
    fr = report["frontier_summary"]
    mig = report.get("migration")
    executed = report.get("engines_executed") or []
    extra = report.get("extra_solvers") or {}
    unexplored = report.get("unexplored_methods") or []

    margin_txt = f"{fr['security_margin_pct']}%" if fr.get("security_margin_pct") is not None else "暂无记录"
    av_txt = f"{pg['avalanche_pct']}%（{pg['avalanche_verdict']}）" if pg.get("ok") else "未执行"
    kat_txt = f"{kat['passed']}/{kat['total']} 通过"
    engines_txt = ", ".join(executed) if executed else "仅快速 KAT/雪崩体检"
    lines = [
        f"# 🤖 SymAgent 一键全自动分析报告：{c['name']} (`{c['slug']}`)",
        "",
        f"- **综合结论**：{verdict['badge']} — {verdict['summary']}",
        f"- **使用定位**：{c['lifecycle_badge']}（{c.get('lifecycle_note') or '标准定位'}）",
        f"- **输入解析**：`{res['query']}` → `{c['slug']}`（{res['match_type']}，置信度 {int(round(res['confidence'] * 100))}%）",
        f"- **核心参数**：家族 `{c.get('family') or '-'}` | 分组 `{c.get('block_bits') or '-'}` bit | 最大密钥 `{c.get('key_bits_max') or '-'}` bit | 轮数 `{c.get('rounds') or '-'}` | 后量子 256-bit 就绪：`{'是' if c.get('pq_ready') else '否'}`",
        f"- **分析深度**：`{report['depth']}` | 耗时 `{report['elapsed_seconds']}s` | 触发引擎：{engines_txt}",
        "",
        "## 1. 实时实现与雪崩体检",
        f"- **官方 KAT 核验**：{kat_txt}",
        f"- **单比特翻转雪崩（SAC 50%）**：{av_txt}",
    ]
    if pg.get("sweep_mean_pct") is not None:
        lines.append(f"- **多比特雪崩均值**：{pg['sweep_mean_pct']}%（标准差 {pg.get('sweep_std_pct')}%）")

    lines.extend([
        "",
        "## 2. SOTA 已知攻击前沿",
        f"- **已知最高攻击轮数**：{fr.get('best_rounds_reached') or '-'} / {fr.get('total_rounds') or '-'} 轮（安全裕度：{margin_txt}）",
        f"- **代表性最优攻击**：{fr.get('best_attack_type') or '暂无公开轮数削减攻击记录'}",
    ])

    if mig and mig.get("needs_migration"):
        lines.extend([
            "",
            "## 3. ⛔ 迁移替代建议（自动触发）",
            f"> {mig['headline']}",
            "",
            "| 推荐替代算法 | 定位 | 最大密钥 | 安全裕度 | 推荐理由 |",
            "| :--- | :--- | :---: | :---: | :--- |",
        ])
        for rec in mig.get("recommendations") or []:
            rm = f"{rec['safety_margin_pct']}%" if rec.get("safety_margin_pct") is not None else "-"
            lines.append(
                f"| `{rec['slug']}` ({rec['name']}) | {rec['lifecycle_badge']} | "
                f"{rec.get('key_bits_max') or '-'} bit | {rm} | {rec.get('reason') or '-'} |"
            )
        lines.append(f"\n- 一键并排对比：`{mig.get('compare_url')}`")

    if extra:
        lines.extend(["", "## 4. 深度专项求解器补充结果"])
        if extra.get("tweakey"):
            tk = extra["tweakey"]
            lines.append(
                f"- **TWEAKEY CP-SAT ({tk.get('cipher')}, {tk.get('model_type')}, {tk.get('rounds')}r)**："
                f"最少活跃 S 盒 = `{tk.get('min_active_sboxes')}`（状态 `{tk.get('status')}`）"
            )
        if extra.get("impossible_zc"):
            iz = extra["impossible_zc"]
            lines.append(
                f"- **不可能差分证明 ({iz.get('cipher')})**：最大可证明轮数 = `{iz.get('max_impossible_rounds')}`"
            )

    if unexplored:
        lines.extend([
            "",
            "## 5. 未探索研究空白（推荐立项切入点）",
            f"- 尚未收录有效基准的攻击方法：{', '.join(unexplored[:8])}",
        ])

    lines.extend([
        "",
        "## 6. 下一步一键操作",
        f"- Web 详情页：`/ciphers/{c['slug']}` | 安全档案卡：`/ciphers/{c['slug']}/dossier` | 实时雪崩：`/playground?cipher={c['slug']}`",
        f"- CLI 复现：`symagent auto {c['slug']} --depth {report['depth']}`",
    ])
    return "\n".join(lines)


def auto_analyze_cipher(
    conn: sqlite3.Connection,
    slug_or_alias: str,
    *,
    depth: str = "standard",
) -> Dict[str, Any]:
    """Universal one-click automated cipher analyzer supporting any slug or alias.

    Depth modes:
      - `quick`: alias resolution + manifest + migration advisor + live KAT & 1-bit avalanche (~0.2s)
      - `standard` (default): `quick` + 8-bit SAC sweep + full dossier applicable solvers (~1-2s)
      - `deep`: `standard` + TWEAKEY CP-SAT / GFN Impossible-Differential U-Method when supported
    """
    t0 = time.perf_counter()
    norm_depth = str(depth or "standard").strip().lower()
    if norm_depth not in ("quick", "standard", "deep"):
        norm_depth = "standard"

    manifest = get_cipher_manifest(conn, slug_or_alias)
    if not manifest.get("ok"):
        return {
            "ok": False,
            "query": slug_or_alias,
            "depth": norm_depth,
            "error": manifest.get("error") or f"unknown cipher: {slug_or_alias}",
            "candidates": manifest.get("candidates", []),
        }

    slug = str(manifest["cipher"]["slug"])
    from . import dossier as _dossier
    from . import playground as _playground

    # 1. Live reference implementation + bit-flip SAC avalanche
    sweep_bits = 0 if norm_depth == "quick" else 8
    pg_res = _playground.run_cipher_playground(conn, slug, sweep_bits=sweep_bits)

    # 2. Full structured security dossier (+ applicable formal/component solvers)
    dos_res = _dossier.generate_cipher_dossier(
        conn,
        slug,
        run_solvers=(norm_depth != "quick"),
        limit_papers=8,
    )

    engines_executed: List[str] = ["kat_verify", "playground_avalanche"]
    solver_results: Dict[str, Any] = {}
    if dos_res.get("ok"):
        sa = dos_res.get("solver_audit") or {}
        for eng in sa.get("engines_executed") or []:
            if eng not in engines_executed:
                engines_executed.append(eng)
        solver_results = dict(sa.get("results") or {})

    # 3. Optional deep extra solvers (TWEAKEY CP-SAT + GFN U-Method Impossible Differential)
    extra_solvers: Dict[str, Any] = {}
    solver_keys = manifest.get("solver_keys") or {}
    if norm_depth == "deep":
        tk_key = solver_keys.get("tweakey")
        if tk_key:
            try:
                from .analysis import tweakey_analyzer

                spec = tweakey_analyzer.TWEAKEY_SPECS.get(tk_key)
                mtype = "sk" if (spec and "sk" in spec.supported_models) else (spec.supported_models[0] if spec else "tk1")
                tk_out = tweakey_analyzer.solve_tweakey_active_sboxes(
                    tk_key, rounds=4, model_type=mtype, timeout=5.0, workers=2
                )
                extra_solvers["tweakey"] = {
                    "cipher": tk_key,
                    "rounds": 4,
                    "model_type": mtype,
                    "status": tk_out.get("status"),
                    "min_active_sboxes": tk_out.get("min_active_sboxes"),
                    "elapsed_seconds": tk_out.get("elapsed_seconds"),
                }
                if "tweakey_cpsat" not in engines_executed:
                    engines_executed.append("tweakey_cpsat")
            except Exception as exc:
                extra_solvers["tweakey_error"] = str(exc)

        iz_gfn = solver_keys.get("iz_gfn")
        if iz_gfn:
            try:
                from .analysis import impossible_zc_analyzer

                iz_out = impossible_zc_analyzer.prove_gfn_umethod_impossible(iz_gfn)
                extra_solvers["impossible_zc"] = {
                    "cipher": iz_gfn,
                    "method": "gfn_u_method",
                    "max_impossible_rounds": iz_out.get("max_impossible_rounds"),
                    "witness": iz_out.get("witness"),
                }
                if "impossible_zc" not in engines_executed:
                    engines_executed.append("impossible_zc")
            except Exception as exc:
                extra_solvers["impossible_zc_error"] = str(exc)

    # 4. Summaries & executive verdict
    kat_info = (dos_res.get("kat_verification") or {}) if dos_res.get("ok") else {}
    kat_summary = {
        "ok": bool(kat_info.get("ok")),
        "passed": int(kat_info.get("passed") or 0),
        "total": int(kat_info.get("total") or 0),
        "failed": int(kat_info.get("failed") or 0),
    }

    av = (pg_res.get("avalanche") or {}) if pg_res.get("ok") else {}
    sw = (pg_res.get("sac_sweep") or {}) if pg_res.get("ok") else {}
    pg_summary = {
        "ok": bool(pg_res.get("ok")),
        "mode": pg_res.get("mode"),
        "roundtrip_ok": pg_res.get("roundtrip_ok"),
        "matches_kat": pg_res.get("matches_kat"),
        "output_hex": str(pg_res.get("output_hex") or "")[:64],
        "avalanche_pct": av.get("avalanche_pct"),
        "sac_deviation_pct": av.get("sac_deviation_pct"),
        "avalanche_verdict": av.get("avalanche_verdict"),
        "sweep_mean_pct": sw.get("mean_avalanche_pct"),
        "sweep_std_pct": sw.get("std_avalanche_pct"),
    }

    fr = (dos_res.get("frontier") or {}) if dos_res.get("ok") else {}
    best_atk = fr.get("best_attack") or {}
    frontier_summary = {
        "total_rounds": fr.get("total_rounds") or manifest["cipher"].get("rounds"),
        "best_rounds_reached": fr.get("best_rounds_reached"),
        "security_margin_pct": fr.get("security_margin_pct"),
        "best_attack_type": best_atk.get("attack_type"),
        "best_attack_time_log2": best_atk.get("time_log2"),
        "best_attack_source": best_atk.get("source_slug"),
    }

    c_info = manifest["cipher"]
    status = str(c_info["lifecycle_status"])
    margin_val = frontier_summary.get("security_margin_pct")
    best_type_l = str(frontier_summary.get("best_attack_type") or "").lower()
    is_impl_only = any(
        tok in best_type_l
        for tok in ("white-box", "whitebox", "fault", "side-channel", "dfa", "dpa", "cpa", "cache", "timing")
    )
    if status == "deprecated":
        verdict = {
            "risk_level": "critical",
            "css": "bad",
            "badge": "⛔ 高危废弃 · 禁止新部署",
            "summary": c_info.get("lifecycle_note") or "该算法已废弃或被实用破译，请立即参考下方迁移建议替换。",
        }
    elif status == "legacy":
        verdict = {
            "risk_level": "warn",
            "css": "warn",
            "badge": "🕰️ 历史遗留 · 建议升级",
            "summary": c_info.get("lifecycle_note") or "该算法属于历史经典/旧模式，新系统建议采用现代标准替代。",
        }
    elif not kat_summary["ok"]:
        verdict = {
            "risk_level": "warn",
            "css": "warn",
            "badge": "⚠️ KAT 向量存在待核查项",
            "summary": f"KAT 核验 {kat_summary['passed']}/{kat_summary['total']}，请检查参考实现参数。",
        }
    elif margin_val is not None and float(margin_val) < 20.0 and not is_impl_only:
        verdict = {
            "risk_level": "warn",
            "css": "warn",
            "badge": f"⚠️ 黑盒安全裕度偏低 ({margin_val}%)",
            "summary": "已知攻击已逼近全轮，适合作为密码分析热点研究对象，生产部署需结合最新攻击模型审慎评估。",
        }
    else:
        impl_note = "（注：最高轮数记录属于白盒/侧信道实现层攻击，需采用掩码/防护实现，黑盒标准仍有效）" if is_impl_only else ""
        verdict = {
            "risk_level": "good",
            "css": "good",
            "badge": f"✅ 体检通过 · {c_info['lifecycle_badge']}",
            "summary": f"官方 KAT 全部通过（{kat_summary['passed']}/{kat_summary['total']}），已自动运行 {len(engines_executed)} 项实时验证与求解引擎。{impl_note}",
        }

    unexplored = ((dos_res.get("literature_review") or {}).get("unexplored_methods") or []) if dos_res.get("ok") else []

    report: Dict[str, Any] = {
        "ok": True,
        "generated_at": utcnow(),
        "elapsed_seconds": round(time.perf_counter() - t0, 4),
        "query": slug_or_alias,
        "depth": norm_depth,
        "resolved": manifest["resolved"],
        "cipher": c_info,
        "verdict": verdict,
        "available_solvers": manifest["solvers"],
        "available_solver_count": manifest["solver_count"],
        "engines_executed": engines_executed,
        "kat_summary": kat_summary,
        "playground_summary": pg_summary,
        "frontier_summary": frontier_summary,
        "solver_results": solver_results,
        "extra_solvers": extra_solvers,
        "migration": manifest.get("migration"),
        "unexplored_methods": unexplored,
        "actions": manifest["actions"],
    }
    report["markdown"] = _render_auto_analyze_markdown(report)
    return report
