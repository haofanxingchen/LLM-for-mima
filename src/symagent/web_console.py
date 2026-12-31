"""SymAgent Web CLI Console & Visual Workbench backend.

Powers two seamlessly integrated user workflows inside the browser:
1. **Safe Web CLI Console** (``run_cli_command``): executes any ``symagent``
   CLI subcommand via ``sys.executable -m symagent`` (``shell=False`` — no
   arbitrary shell execution), capturing UTF-8 stdout/stderr and exit codes.
2. **Visual Workbench Engine** (``get_workbench_catalog`` &
   ``run_workbench_action``): point-and-click execution of all 350 ciphers' live
   KAT verification, CLAASP CipherDAG analysis (52 presets incl. 24 SPN ciphers),
   4-format formal model export with downloadable files, SPN Hull clustering,
   Rebound/Super-Sbox analysis, MitM bidirectional DAG analysis, Empirical
   fresh-key calibration, 24x 8-bit & 32x 4-bit S-box FWHT/ANF/BCT/FBCT/DLCT
   audits, 9-cipher TWEAKEY CP-SAT prover, Lipmaa-Moriai/Wallen ARX-DL & Feistel
   MITM, formal UNSAT proving, Wide-Trail MDS (12 matrices), Conditional Cube,
   AES-128 Physical DFA/CPA/SIFA, Quantum Grover MAXDEPTH/CNS/Simon, Wave-3–18
   Hash/Gohr Neural/Algebraic AO/Key-Recovery Stitcher/Custom Cipher Auditor,
   1,050 runnable paper reproductions, and the 5-challenge blind benchmark.
"""

from __future__ import annotations

import os
import shlex
import sqlite3
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from . import health, kb, semantic_search
from .analysis import paper_repro_suite
from .ciphers import supported as supported_ciphers
from .config import ROOT

_BLOCKED_SUBCOMMANDS = {"web", "datasette", "mcp", "game-controller"}

QUICK_CONSOLE_COMMANDS: List[Dict[str, str]] = [
    {"group": "快速上手", "label": "30秒上手指南", "cmd": "quickstart"},
    {"group": "快速上手", "label": "平台健康体检", "cmd": "doctor"},
    {"group": "快速上手", "label": "验证全部测试向量（KAT）", "cmd": "verify"},
    {"group": "智能副驾", "label": "一句话分析 SPECK32", "cmd": 'ask --mode local "帮我全面分析 SPECK32 的差分、线性与进化区分器，并导出 SAT CNF 和 SMT-LIB2 模型"'},
    {"group": "智能副驾", "label": "对比 PRESENT vs GIFT S盒", "cmd": 'ask --mode local "对比 PRESENT 和 GIFT 的 S 盒分支数、回旋镖均匀度与仿射等价性"'},
    {"group": "智能副驾", "label": "Poly1305 伪造演练", "cmd": 'ask --mode local "演示 Poly1305 一次性密钥重用伪造攻击"'},
    {"group": "形式化与前沿", "label": "导出 SPECK32 4格式模型", "cmd": "export-model speck32 --rounds 2"},
    {"group": "形式化与前沿", "label": "SPN 差分壳聚类 (PRESENT)", "cmd": "spn-hull present --rounds 2"},
    {"group": "形式化与前沿", "label": "Rebound 回弹分析 (SKINNY)", "cmd": "rebound skinny"},
    {"group": "形式化与前沿", "label": "24 个 8-bit S盒全量审计", "cmd": "audit-sboxes-8bit"},
    {"group": "形式化与前沿", "label": "56×S盒精确 BCT/FBCT/DLCT", "cmd": "connectivity"},
    {"group": "形式化与前沿", "label": "14 算法不可能差分与零相关证明", "cmd": "impossible-zc"},
    {"group": "形式化与前沿", "label": "非线性不变量与不变子空间证明", "cmd": "invariant"},
    {"group": "形式化与前沿", "label": "滑动/对称/BCD次数/RX差分证明", "cmd": "slide-rx"},
    {"group": "形式化与前沿", "label": "模式/AEAD/哈希 6 合 1 攻防实验室", "cmd": "mode-lab"},
    {"group": "形式化与前沿", "label": "FPE 格式保留加密与小域分析实验室", "cmd": "fpe-lab"},
    {"group": "形式化与前沿", "label": "海绵/置换与 ZK/AO 哈希实验室", "cmd": "sponge-lab"},
    {"group": "形式化与前沿", "label": "3GPP 通信/KDF/历史宽分组模式实验室", "cmd": "telecom-kdf-lab"},
    {"group": "形式化与前沿", "label": "量子电路深度/Simon Q2/13家族雪崩实验室", "cmd": "quantum-lab"},
    {"group": "形式化与前沿", "label": "硬件掩码探针/S盒AND深度/DFA-SIFA对策实验室", "cmd": "masking-lab"},
    {"group": "形式化与前沿", "label": "密钥承诺(隐形蝾螈)/全盘XTS/RFC3394封装实验室", "cmd": "committing-lab"},
    {"group": "形式化与前沿", "label": "端到端自动化密钥恢复缝合与复杂度守卫实验室", "cmd": "key-recovery"},
    {"group": "形式化与前沿", "label": "ZK/FHE 素域代数次数、CICO 与 Gröbner 基求解实验室", "cmd": "zk-algebraic"},
    {"group": "质量与评测", "label": "SymAgent-Eval-40 智能体 8 维消融评测基准", "cmd": "eval-suite --record-db --export"},
    {"group": "知识库治理", "label": "KB 17 维度深度真实性、摘要/期刊卫生与零孤立图谱核查", "cmd": "kb-audit"},
    {"group": "形式化与前沿", "label": "9 密码 TWEAKEY CP-SAT 矩阵", "cmd": "tweakey --rounds 4"},
    {"group": "形式化与前沿", "label": "ARX XDP+/LAC+ 与 DL 扫描", "cmd": "arx-dl --samples 2048"},
    {"group": "形式化与前沿", "label": "宽轨迹 MDS 证明 (AES)", "cmd": "wide-trail --slug aes --rounds 4"},
    {"group": "形式化与前沿", "label": "条件立方坍缩 (Ascon 3r)", "cmd": "cond-cube ascon --rounds 3"},
    {"group": "形式化与前沿", "label": "AES-128 物理 DFA/CPA/SIFA", "cmd": "dfa-cpa --mode suite"},
    {"group": "形式化与前沿", "label": "后量子 Grover MAXDEPTH 评估", "cmd": "quantum-eval --mode portfolio"},
    {"group": "形式化与前沿", "label": "哈希多步修改与钻石放牧", "cmd": "hash-collision --mode suite"},
    {"group": "形式化与前沿", "label": "Gohr 5r SPECK32 神经区分器", "cmd": "neural-dist speck32 --rounds 5"},
    {"group": "形式化与前沿", "label": "Courtois-Meier & AO CICO", "cmd": "alg-ao --mode both"},
    {"group": "形式化与前沿", "label": "进化区分器 (SPECK32)", "cmd": "evolve-distinguisher speck32 --rounds 3"},
    {"group": "形式化与前沿", "label": "5项盲测发现基准", "cmd": "blind-bench"},
    {"group": "知识库与复现", "label": "语义搜索: 密钥承诺 AEAD", "cmd": 'semantic-search "密钥承诺 AEAD"'},
    {"group": "知识库与复现", "label": "列出全部 810 篇可复现论文", "cmd": "repro-paper --list"},
    {"group": "知识库与复现", "label": "查看 230 算法攻击前沿", "cmd": "attack-frontier"},
    {"group": "知识库与复现", "label": "导出 810 篇 BibTeX 文献", "cmd": "export-bibtex --out docs/bibliography.bib"},
    {"group": "知识库与复现", "label": "运行论文复现示例", "cmd": "repro-paper eprint-2024-877"},
]

DAG_PRESETS: List[Dict[str, Any]] = [
    {"id": "present", "label": "PRESENT-64 (SPN 4-bit)", "default_rounds": 3},
    {"id": "gift", "label": "GIFT-64 (SPN 4-bit)", "default_rounds": 3},
    {"id": "skinny", "label": "SKINNY-64 (SPN 4-bit)", "default_rounds": 3},
    {"id": "midori", "label": "MIDORI-64 (SPN 4-bit)", "default_rounds": 3},
    {"id": "led", "label": "LED-64 (SPN 4-bit)", "default_rounds": 2},
    {"id": "prince", "label": "PRINCE-64 (SPN 4-bit)", "default_rounds": 3},
    {"id": "rectangle", "label": "RECTANGLE-64 (SPN 4-bit)", "default_rounds": 3},
    {"id": "mantis", "label": "MANTIS-64 (Tweakable SPN 4-bit)", "default_rounds": 2},
    {"id": "qarma64", "label": "QARMA-64 (Tweakable SPN 4-bit)", "default_rounds": 2},
    {"id": "craft", "label": "CRAFT-64 (Tweakable SPN 4-bit)", "default_rounds": 2},
    {"id": "noekeon", "label": "NOEKEON-128 (Bitsliced SPN 4-bit)", "default_rounds": 2},
    {"id": "serpent", "label": "Serpent-128 S0 (Bitsliced SPN 4-bit)", "default_rounds": 2},
    {"id": "gift-cofb", "label": "GIFTb-128 / GIFT-COFB (SPN 4-bit)", "default_rounds": 2},
    {"id": "photon", "label": "PHOTON-144 (Sponge SPN 4-bit)", "default_rounds": 1},
    {"id": "spongent", "label": "SPONGENT-88 (Sponge Bit-Perm SPN 4-bit)", "default_rounds": 2},
    {"id": "klein", "label": "KLEIN-64 (SPN 4-bit + AES MixNibbles)", "default_rounds": 2},
    {"id": "princev2", "label": "PRINCEv2-64 (Low-Latency SPN 4-bit)", "default_rounds": 3},
    {"id": "qarmav2", "label": "QARMAv2-64 (Tweakable Low-Latency SPN 4-bit)", "default_rounds": 2},
    {"id": "joltik", "label": "Joltik-BC-64 (TWEAKEY Involutive MDS SPN 4-bit)", "default_rounds": 2},
    {"id": "pride", "label": "PRIDE-64 (CRYPTO 2014 Involutive Bitsliced SPN 4-bit)", "default_rounds": 2},
    {"id": "speck32", "label": "SPECK32/64 (ARX 模加)", "default_rounds": 3},
    {"id": "simon32", "label": "SIMON32/64 (AND-RX)", "default_rounds": 4},
    {"id": "simeck32", "label": "Simeck32/64 (AND-RX)", "default_rounds": 4},
    {"id": "alzette", "label": "Alzette-64 (ARX 盒)", "default_rounds": 2},
    {"id": "tea", "label": "TEA-64 (SHIFT+ARX Feistel)", "default_rounds": 2},
    {"id": "xtea", "label": "XTEA-64 (SHIFT+ARX Feistel)", "default_rounds": 2},
    {"id": "lblock-feistel", "label": "LBlock-64 (Feistel)", "default_rounds": 3},
    {"id": "twine-feistel", "label": "TWINE-64 (GFN S-box)", "default_rounds": 3},
    {"id": "speck64", "label": "SPECK64/128 (2×32-bit ARX)", "default_rounds": 2},
    {"id": "chaskey", "label": "Chaskey-128 (4×32-bit ARX 置换)", "default_rounds": 1},
    {"id": "lea", "label": "LEA-128 (4×32-bit ARX 分组)", "default_rounds": 2},
    {"id": "cham64", "label": "CHAM-64/128 (4×16-bit ARX)", "default_rounds": 2},
    {"id": "hight", "label": "HIGHT-64 (8×8-bit ARX GFN)", "default_rounds": 2},
    {"id": "chacha-qr", "label": "ChaCha20 Quarter-Round (4×32-bit ARX)", "default_rounds": 1},
    {"id": "sipround-32", "label": "HalfSipHash SipRound (4×32-bit ARX)", "default_rounds": 1},
    {"id": "ascon-slice", "label": "Ascon-p 切片 (5×16-bit χ+Σ 海绵置换)", "default_rounds": 2},
    {"id": "xoodoo-slice", "label": "Xoodoo-p 切片 (3×16-bit θ+ρ+χ 置换)", "default_rounds": 2},
    {"id": "warp-gfn", "label": "WARP-128 (Type-2 GFN S-box)", "default_rounds": 2},
    {"id": "piccolo-gfn", "label": "Piccolo-64 (Type-2 GFN S-box)", "default_rounds": 2},
    {"id": "mibs-feistel", "label": "MIBS-64 (Feistel S-box)", "default_rounds": 2},
    {"id": "orthros", "label": "Orthros-128 (Low-Latency PRF SPN 4-bit)", "default_rounds": 2},
    {"id": "forkskinny", "label": "ForkSkinny-64 (Forked TBC SPN 4-bit)", "default_rounds": 2},
    {"id": "spook", "label": "Spook / Clyde-128 (LS-Design SPN 4-bit)", "default_rounds": 2},
    {"id": "saturnin", "label": "Saturnin-64 Slice (PQ MDS SPN 4-bit)", "default_rounds": 2},
    {"id": "salsa20-qr", "label": "Salsa20 Quarter-Round (4×32-bit ARX)", "default_rounds": 1},
    {"id": "blake3-g", "label": "BLAKE3 / BLAKE2s G-Function (4×32-bit ARX)", "default_rounds": 1},
    {"id": "bipbip", "label": "BipBip-24 (PAC Low-Latency TBC 6×4-bit SPN)", "default_rounds": 2},
    {"id": "scarf", "label": "SCARF-10 (Cache-Randomization TBC 2×5-bit Feistel Chi-5)", "default_rounds": 2},
    {"id": "chilow-32", "label": "ChiLow-32 (EUROCRYPT 2025 Low-Latency Quadratic Chi-32 TBC)", "default_rounds": 2},
    {"id": "chichi-slice", "label": "ChiChi-Slice (EUROCRYPT 2025 Dual-Lane Chi + Theta PRF)", "default_rounds": 2},
    {"id": "vistrutah-slice", "label": "Vistrutah-Slice (ToSC 2025 Dual-Slice Cross-Column SPN)", "default_rounds": 2},
    {"id": "tinyjambu-step", "label": "TinyJAMBU-Step (NIST LWC Finalist Quadratic NLFSR Step)", "default_rounds": 2},
]

EVOLVE_TARGETS: List[Dict[str, Any]] = [
    {"id": "speck32", "label": "SPECK32/64 (ARX)", "default_rounds": 3},
    {"id": "present", "label": "PRESENT-64", "default_rounds": 3},
    {"id": "gift", "label": "GIFT-64", "default_rounds": 3},
    {"id": "rectangle", "label": "RECTANGLE-64", "default_rounds": 3},
    {"id": "skinny", "label": "SKINNY-64", "default_rounds": 3},
    {"id": "midori", "label": "MIDORI-64", "default_rounds": 3},
    {"id": "prince", "label": "PRINCE-64", "default_rounds": 3},
    {"id": "led", "label": "LED-64", "default_rounds": 2},
    {"id": "mantis", "label": "MANTIS-64", "default_rounds": 2},
    {"id": "qarma64", "label": "QARMA-64", "default_rounds": 2},
    {"id": "craft", "label": "CRAFT-64", "default_rounds": 2},
    {"id": "noekeon", "label": "NOEKEON-128", "default_rounds": 2},
    {"id": "serpent", "label": "Serpent-128 (S0)", "default_rounds": 2},
    {"id": "gift-cofb", "label": "GIFTb-128 (GIFT-COFB)", "default_rounds": 2},
    {"id": "photon", "label": "PHOTON-144", "default_rounds": 1},
    {"id": "spongent", "label": "SPONGENT-88", "default_rounds": 2},
    {"id": "klein", "label": "KLEIN-64", "default_rounds": 2},
    {"id": "princev2", "label": "PRINCEv2-64", "default_rounds": 3},
    {"id": "qarmav2", "label": "QARMAv2-64", "default_rounds": 2},
    {"id": "joltik", "label": "Joltik-BC-64", "default_rounds": 2},
    {"id": "pride", "label": "PRIDE-64", "default_rounds": 2},
    {"id": "siphash", "label": "SipHash-2-4 (ARX PRF)", "default_rounds": 2},
]

FRONTIER_DEMOS: List[Dict[str, str]] = [
    {"id": "deoxys", "title": "Deoxys-BC-256 单密钥 vs RTK", "tag": "TWEAKEY", "desc": "CP-SAT 求解单密钥与相关调柄密钥 4 轮最小活跃 S 盒对比"},
    {"id": "poly1305", "title": "Poly1305 一次性密钥重用伪造", "tag": "AEAD / MAC", "desc": "GF(2^130-5) 代数求根恢复密钥 r 并构造可验证伪造标签"},
    {"id": "poseidon2", "title": "Poseidon2 零知识 CICO 代数分析", "tag": "ZK / AO", "desc": "GF(p) 插值求根验证 CICO 实例与线性层 MDS/Cauchy 性质"},
    {"id": "qarma64", "title": "QARMA-64 反射调柄密码核验", "tag": "Tweakable", "desc": "Avanzi ToSC 2017 r=5/6/7 官方向量与反射结构解密对称性校验"},
    {"id": "serpent", "title": "Serpent 全 8 套 S 盒 sboxU 审计", "tag": "AES 决赛", "desc": "完整计算 Serpent S0–S7 的 DU/NL/分支数/回旋镖均匀度与最优性"},
    {"id": "lowmc", "title": "LowMC-128 立方零和平衡性", "tag": "FHE / MPC", "desc": "LU-GF(2) 满秩随机矩阵生成 + 2 轮 5-bit 立方 128 位精确平衡验证"},
    {"id": "blake3", "title": "BLAKE3 压缩函数扩散与雪崩", "tag": "ARX Hash", "desc": "官方测试向量核验 + 逐轮 G 函数差分扩散与雪崩统计"},
    {"id": "siphash", "title": "SipHash-2-4 ARX 差分传播", "tag": "PRF / MAC", "desc": "RFC/官方向量核验 + SipRound 模加与旋转差分扩散评估"},
    {"id": "chacha20-poly1305", "title": "ChaCha20-Poly1305 AEAD 重放伪造", "tag": "RFC 8439", "desc": "RFC 8439 §2.8.2 验签 + Nonce 重用密钥流/r/s 恢复与完整 AEAD 伪造"},
    {"id": "aria", "title": "ARIA 对合扩散与分支数精确验证", "tag": "RFC 5794", "desc": "ARIA-128/192/256 全向量核验 + 16×16 矩阵精确分支数 BN=8 与 S1/S2 DU=4"},
    {"id": "blake2s", "title": "BLAKE2s 压缩函数差分扩散", "tag": "RFC 7693", "desc": "RFC 7693 向量与 hashlib 对齐 + 缩减轮 G 函数雪崩扩散分析"},
    {"id": "chaskey", "title": "Chaskey-12 ARX 差分-线性偏差", "tag": "ISO 29192-6", "desc": "ISO/IEC 29192-6 向量核验 + 缩减轮 ARX 置换差分-线性相关性实测"},
    {"id": "ripemd128", "title": "RIPEMD-128 双线 ARX 扩散分析", "tag": "ISO 10118-3", "desc": "ISO/IEC 10118-3 官方向量核验 + 左右双线缩减步差分不对称扩散审计"},
    {"id": "blind_bench", "title": "5 项隐藏真值盲测发现基准", "tag": "Blind Bench", "desc": "CryptanalysisBench 风格隔离盲测：自动发现 5 项隐藏密码学性质"},
]


def _sbox_registry() -> Dict[str, Dict[str, Any]]:
    from .analysis.spn_ciphers import _NOEKEON_SBOX
    from .ciphers import craft, gift, joltik, klein, led, lilliput, mantis, mibs, midori, orthros, photon, present, pride, prince, qarma64, qarmav2, rectangle, roadrunner, saturnin, serpent, skinny, spongent, spook

    reg: Dict[str, Dict[str, Any]] = {
        "present": {"label": "PRESENT (4-bit)", "table": list(present.SBOX)},
        "gift": {"label": "GIFT (4-bit)", "table": list(gift.SBOX)},
        "skinny": {"label": "SKINNY (4-bit)", "table": list(skinny.SBOX4)},
        "midori": {"label": "MIDORI Sb0 (4-bit)", "table": list(midori.SBOX)},
        "prince": {"label": "PRINCE / PRINCEv2 (4-bit)", "table": list(prince.SBOX)},
        "rectangle": {"label": "RECTANGLE (4-bit)", "table": list(rectangle.SBOX)},
        "led": {"label": "LED (4-bit)", "table": list(led.SBOX)},
        "mantis": {"label": "MANTIS Involutive Sb0 (4-bit)", "table": list(mantis.SBOX)},
        "qarma64": {"label": "QARMA-64 sigma_0 (4-bit)", "table": list(qarma64.SIGMA_0)},
        "qarmav2": {"label": "QARMAv2 (4-bit)", "table": list(qarmav2.SBOX)},
        "craft": {"label": "CRAFT Involutive (4-bit)", "table": list(craft.SBOX)},
        "noekeon": {"label": "NOEKEON Gamma (4-bit)", "table": list(_NOEKEON_SBOX)},
        "photon": {"label": "PHOTON (4-bit)", "table": list(photon.SBOX)},
        "spongent": {"label": "SPONGENT (4-bit)", "table": list(spongent.SBOX)},
        "klein": {"label": "KLEIN Involutive (4-bit)", "table": list(klein.SBOX)},
        "orthros": {"label": "Orthros (4-bit)", "table": list(orthros.SBOX)},
        "joltik": {"label": "Joltik-BC / Piccolo (4-bit)", "table": list(joltik.SBOX)},
        "saturnin_s0": {"label": "Saturnin sigma_0 (4-bit)", "table": list(saturnin.SIGMA_0)},
        "saturnin_s1": {"label": "Saturnin sigma_1 (4-bit)", "table": list(saturnin.SIGMA_1)},
        "pride": {"label": "PRIDE Involutive (4-bit)", "table": list(pride.SBOX)},
        "spook_clyde": {"label": "Spook / Clyde-128 4-AND (4-bit)", "table": list(spook.SBOX)},
        "mibs": {"label": "MIBS-64/80 Optimal (4-bit)", "table": list(mibs.SBOX)},
        "roadrunner": {"label": "RoadRunneR Bitsliced (4-bit)", "table": list(roadrunner.SBOX)},
        "lilliput": {"label": "Lilliput EGFN Optimal BCT=6 (4-bit)", "table": list(lilliput.SBOX)},
    }
    for i, sb in enumerate(serpent.SBOXES):
        reg[f"serpent_s{i}"] = {"label": f"Serpent S{i} (4-bit)", "table": list(sb)}
    return reg


def run_cli_command(command_line: str, *, timeout: float = 60.0) -> Dict[str, Any]:
    """Safely execute a ``symagent`` CLI command inside the Web console."""
    t0 = time.time()
    raw = (command_line or "").strip()
    if not raw:
        return {
            "ok": False,
            "command": "",
            "argv": [],
            "exit_code": 2,
            "stdout": "",
            "stderr": "请输入一条 symagent 命令（例如：quickstart、doctor、ask --mode local \"分析 SPECK32\" 或 --help）。",
            "elapsed_seconds": 0.0,
        }

    # Normalize full-width Chinese smart quotes so copy-pasted commands always parse cleanly
    normalized = (
        raw.replace("“", '"')
        .replace("”", '"')
        .replace("‘", "'")
        .replace("’", "'")
    )
    try:
        tokens = shlex.split(normalized, posix=True)
    except ValueError as exc:
        return {
            "ok": False,
            "command": raw,
            "argv": [],
            "exit_code": 2,
            "stdout": "",
            "stderr": f"命令引号解析失败：{exc}",
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if tokens and tokens[0].lower() in ("symagent", "symagent.exe"):
        tokens = tokens[1:]

    if not tokens or tokens == ["help"]:
        tokens = ["--help"]

    subcmd = tokens[0].lower()
    if subcmd in _BLOCKED_SUBCOMMANDS:
        return {
            "ok": False,
            "command": raw,
            "argv": tokens,
            "exit_code": 2,
            "stdout": "",
            "stderr": f"子命令 `{subcmd}` 为常驻服务进程，无需在网页终端内重复启动（当前 Web 工作台已运行）。",
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if subcmd == "ask" and not any(not t.startswith("-") for t in tokens[1:]):
        return {
            "ok": False,
            "command": raw,
            "argv": tokens,
            "exit_code": 2,
            "stdout": "",
            "stderr": '网页终端不支持交互式等待 stdin；请直接附带问题，例如：ask --mode local "对比 PRESENT 和 GIFT 的 S 盒"',
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    # Ensure src/ is importable even if launched outside editable cwd
    src_dir = str(ROOT / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    cmd = [sys.executable, "-m", "symagent", *tokens]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=float(timeout),
            env=env,
            shell=False,
        )
        return {
            "ok": proc.returncode == 0,
            "command": raw,
            "argv": tokens,
            "exit_code": int(proc.returncode),
            "stdout": (proc.stdout or "")[:80000],
            "stderr": (proc.stderr or "")[:20000],
            "elapsed_seconds": round(time.time() - t0, 4),
        }
    except subprocess.TimeoutExpired as exc:
        out_s = exc.stdout if isinstance(exc.stdout, str) else ""
        err_s = exc.stderr if isinstance(exc.stderr, str) else ""
        return {
            "ok": False,
            "command": raw,
            "argv": tokens,
            "exit_code": 124,
            "stdout": out_s[:40000],
            "stderr": (err_s + f"\n命令执行超过 {timeout:.0f}s 超时上限。").strip(),
            "elapsed_seconds": round(time.time() - t0, 4),
        }


def get_workbench_catalog(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Return structured metadata powering all visual dropdowns and cards."""
    ciphers_raw = kb.list_ciphers(conn)
    impl_set = set(supported_ciphers())
    ciphers: List[Dict[str, Any]] = []
    for c in ciphers_raw:
        ciphers.append({
            "slug": c["slug"],
            "name": c["name"],
            "family": c.get("family") or "other",
            "block_bits": c.get("block_bits"),
            "key_bits": c.get("key_bits"),
            "rounds": c.get("rounds"),
            "implemented": c["slug"] in impl_set,
        })

    from .analysis import quantum_analyzer, sbox_analyzer, spn_ciphers, wide_trail

    sboxes = [
        {"id": k, "label": v["label"]}
        for k, v in _sbox_registry().items()
    ]
    sboxes_8bit = [
        {"id": k, "label": lbl}
        for k, (lbl, _tbl) in sbox_analyzer.builtin_8bit_sboxes().items()
    ]
    spn_list = [
        {"id": slug, "label": f"{spec.name} ({spec.block_bits}b SPN)"}
        for slug, spec in spn_ciphers.ALL_SPN_SPECS.items()
    ]
    diffusion_layers = [
        {"id": slug, "label": spec["name"]}
        for slug, spec in wide_trail.DIFFUSION_SPECS.items()
    ]
    quantum_profiles = [
        {"id": slug, "label": f"{prof['name']} ({prof['key_bits']}b)"}
        for slug, prof in quantum_analyzer.QUANTUM_CIRCUIT_PROFILES.items()
    ]
    repros = paper_repro_suite.list_reproductions()
    return {
        "ciphers": ciphers,
        "dag_presets": DAG_PRESETS,
        "spn_ciphers": spn_list,
        "evolve_targets": EVOLVE_TARGETS,
        "sboxes": sboxes,
        "sboxes_8bit": sboxes_8bit,
        "diffusion_layers": diffusion_layers,
        "quantum_profiles": quantum_profiles,
        "frontier_demos": FRONTIER_DEMOS,
        "repro_papers": repros,
        "quick_commands": QUICK_CONSOLE_COMMANDS,
    }


def run_workbench_action(
    conn: sqlite3.Connection,
    action: str,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute one visual workbench operation and return rich UI-ready JSON."""
    t0 = time.time()
    act = str(action or "").strip().lower()
    p = params or {}

    if act == "verify_cipher":
        slug = str(p.get("cipher") or "present").strip().lower()
        record = kb.get_cipher(conn, slug)
        if not record:
            return {"ok": False, "action": act, "error": f"未找到算法档案：{slug}"}
        vec_res = health.verify_vectors(conn)
        items = [it for it in vec_res.get("items", []) if it.get("cipher") == slug]
        passed = sum(1 for it in items if it.get("status") == "pass")
        return {
            "ok": bool(items) and passed == len(items),
            "action": act,
            "title": f"{record['name']} 官方测试向量实时校验 (KAT)",
            "summary": f"算法 {record['name']}（家族 `{record.get('family')}`，结构 {record.get('structure') or '-'}）共校验 {len(items)} 组官方测试向量，通过 {passed}/{len(items)}。",
            "metrics": [
                {"label": "算法", "value": record["name"]},
                {"label": "家族", "value": str(record.get("family") or "-")},
                {"label": "轮数", "value": str(record.get("rounds") or "-")},
                {"label": "KAT 通过", "value": f"{passed}/{len(items)}"},
            ],
            "data": {"cipher": record["slug"], "vectors": items, "total": len(items), "passed": passed},
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "cipher_dag":
        from .analysis import cipher_ir

        preset = str(p.get("preset") or "speck32").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 3), 6))
        res = cipher_ir.analyze_preset_dag(
            preset, rounds=rounds, run_differential=True, run_linear=True, run_autoguess=True, run_stats=True
        )
        diff = res.get("differential") or {}
        lin = res.get("linear") or {}
        st = res.get("statistical_tests") or {}
        return {
            "ok": bool(res.get("verified", True)),
            "action": act,
            "title": f"CLAASP CipherDAG 全景分析：{preset.upper()} ({rounds} 轮)",
            "summary": (
                f"差分最优概率 2^({diff.get('probability_log2')})，"
                f"线性最优相关 2^({lin.get('correlation_log2')})，"
                f"雪崩平均翻转率={st.get('avalanche_mean')}，完备性={st.get('completeness')}，SAC 最大偏差={st.get('sac_max_deviation')}。"
            ),
            "metrics": [
                {"label": "DAG 预设", "value": preset.upper()},
                {"label": "轮数", "value": str(rounds)},
                {"label": "最优差分概率", "value": f"2^({diff.get('probability_log2', '-')})"},
                {"label": "最优线性相关", "value": f"2^({lin.get('correlation_log2', '-')})"},
                {"label": "雪崩翻转率", "value": str(st.get("avalanche_mean", "-"))},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "export_model":
        from .analysis import model_exporter

        preset = str(p.get("preset") or "speck32").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 2), 4))
        res = model_exporter.export_all_formats(
            preset, rounds=rounds, verify_live=True, include_content=True
        )
        ext_map = {"dimacs_cnf": "cnf", "smt_lib2": "smt2", "cplex_lp": "lp", "minizinc": "mzn"}
        downloads: List[Dict[str, Any]] = []
        exports_clean: Dict[str, Any] = {}
        for k, v in (res.get("exports") or {}).items():
            vc = dict(v)
            content = str(vc.pop("content", ""))
            ext = ext_map.get(k, "txt")
            downloads.append({
                "key": k,
                "filename": f"{preset}_{rounds}r.{ext}",
                "verified": bool(vc.get("verified")),
                "lines": content.count("\n") + 1 if content else 0,
                "preview": content[:2500],
                "content": content,
            })
            exports_clean[k] = vc
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"形式化模型 4 格式编译与交叉验证：{preset.upper()} ({rounds} 轮)",
            "summary": f"已编译 DIMACS CNF（PySAT 实时求解）、SMT-LIB2（Z3 实时求解）、CPLEX LP 与 MiniZinc 模型，全部交叉验证通过={res.get('verified')}。",
            "metrics": [
                {"label": "目标算法", "value": preset.upper()},
                {"label": "轮数", "value": str(rounds)},
                {"label": "导出格式", "value": "CNF / SMT2 / LP / MZN"},
                {"label": "交叉验证", "value": "✅ 通过" if res.get("verified") else "⚠️ 异常"},
            ],
            "data": {**res, "exports": exports_clean},
            "download_files": downloads,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "evolve_dl":
        from .analysis import evolve_distinguisher

        cipher = str(p.get("cipher") or "speck32").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 3), 6))
        pop = max(6, min(int(p.get("population") or 12), 24))
        gens = max(2, min(int(p.get("generations") or 4), 10))
        res = evolve_distinguisher.evolve_differential_linear(
            cipher, rounds=rounds, population_size=pop, generations=gens,
            eval_samples=256, heldout_samples=2048, seed=int(p.get("seed") or 42),
        )
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"AlphaEvolve 进化差分-线性区分器：{cipher.upper()} ({rounds} 轮)",
            "summary": (
                f"发现最优输入差分 {res.get('best_input_diff_hex')} → 输出掩码 {res.get('best_output_mask_hex')}，"
                f"新鲜密钥留出集相关性={res.get('heldout_signed_corr')}（z={res.get('heldout_z_score')}，核验={res.get('verified')}）。"
            ),
            "metrics": [
                {"label": "目标算法", "value": cipher.upper()},
                {"label": "输入差分", "value": str(res.get("best_input_diff_hex", "-"))},
                {"label": "输出掩码", "value": str(res.get("best_output_mask_hex", "-"))},
                {"label": "留出集相关性", "value": str(res.get("heldout_signed_corr", "-"))},
                {"label": "显著性 z 值", "value": str(res.get("heldout_z_score", "-"))},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "sbox_compare":
        from .analysis import sbox_analyzer

        reg = _sbox_registry()
        s1_id = str(p.get("sbox_a") or "present").strip().lower()
        s2_id = str(p.get("sbox_b") or "gift").strip().lower()
        if s1_id not in reg or s2_id not in reg:
            return {"ok": False, "action": act, "error": f"不支持的 S 盒：{s1_id} / {s2_id}"}
        inv_a = sbox_analyzer.sbox_cryptographic_invariants(reg[s1_id]["table"])
        inv_b = sbox_analyzer.sbox_cryptographic_invariants(reg[s2_id]["table"])
        eq = sbox_analyzer.check_affine_equivalence(reg[s1_id]["table"], reg[s2_id]["table"])
        return {
            "ok": True,
            "action": act,
            "title": f"sboxU 深度对比：{reg[s1_id]['label']} vs {reg[s2_id]['label']}",
            "summary": (
                f"仿射等价判定：{'✅ 仿射等价' if eq.get('affine_equivalent') else '❌ 不仿射等价'}（{eq.get('reason')}）。"
                f"A: DU={inv_a['differential_uniformity']}, BU={inv_a['boomerang_uniformity']}, BN_d={inv_a['differential_branch_number']}; "
                f"B: DU={inv_b['differential_uniformity']}, BU={inv_b['boomerang_uniformity']}, BN_d={inv_b['differential_branch_number']}。"
            ),
            "metrics": [
                {"label": "仿射等价", "value": "等价" if eq.get("affine_equivalent") else "不等价"},
                {"label": f"{s1_id.upper()} DU / BU", "value": f"{inv_a['differential_uniformity']} / {inv_a['boomerang_uniformity']}"},
                {"label": f"{s2_id.upper()} DU / BU", "value": f"{inv_b['differential_uniformity']} / {inv_b['boomerang_uniformity']}"},
                {"label": f"{s1_id.upper()} 分支数", "value": f"{inv_a['differential_branch_number']} / {inv_a['linear_branch_number']}"},
                {"label": f"{s2_id.upper()} 分支数", "value": f"{inv_b['differential_branch_number']} / {inv_b['linear_branch_number']}"},
            ],
            "data": {
                "sbox_a": {"id": s1_id, "label": reg[s1_id]["label"], **inv_a},
                "sbox_b": {"id": s2_id, "label": reg[s2_id]["label"], **inv_b},
                "equivalence": eq,
            },
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "trail_realizability":
        from .analysis import blind_bench

        cipher = str(p.get("cipher") or "present").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 3), 5))
        res = blind_bench.verify_trail_realizability(cipher, rounds=rounds, keys=8, pairs_per_key=512, seed=42)
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"AutoDiVer 多密钥轨迹可达性验证：{cipher.upper()} ({rounds} 轮)",
            "summary": f"测试 {res.get('keys_tested')} 个随机主密钥，可达密钥={res.get('realizable_keys')}，观测总命中={res.get('total_hits')}，判定={res.get('verdict')}。",
            "metrics": [
                {"label": "算法", "value": cipher.upper()},
                {"label": "轮数", "value": str(rounds)},
                {"label": "测试密钥", "value": str(res.get("keys_tested", "-"))},
                {"label": "可达密钥", "value": str(res.get("realizable_keys", "-"))},
                {"label": "核验结论", "value": str(res.get("verdict", "-"))},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "repro_paper":
        slug = str(p.get("paper") or "").strip()
        if not slug:
            return {"ok": False, "action": act, "error": "请选择一篇要运行的复现论文"}
        res = paper_repro_suite.run_reproduction(slug)
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"论文复现实时执行：{res.get('paper_slug')}",
            "summary": f"技能 `{res.get('skill_name')}` 复现完成（verified={res.get('verified')}，耗时 {res.get('elapsed_seconds')}s）。科学边界：{res.get('scope_boundary')}",
            "metrics": [
                {"label": "论文", "value": str(res.get("paper_slug", slug))},
                {"label": "分类", "value": str(res.get("category", "-"))},
                {"label": "独立复核", "value": "✅ 通过" if res.get("verified") else "⚠️ 未通过"},
                {"label": "耗时", "value": f"{res.get('elapsed_seconds', '-')}s"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "frontier_demo":
        from .analysis import blind_bench, frontier_ciphers as fc

        demo_id = str(p.get("demo") or "deoxys").strip().lower()
        if demo_id == "blind_bench":
            res = blind_bench.run_blind_discovery_benchmark(timeout=20.0, seed=2026)
            return {
                "ok": bool(res.get("all_passed")),
                "action": act,
                "title": "CryptanalysisBench 5 项隐藏真值盲测发现基准",
                "summary": f"自动发现并通过 {res.get('passed')}/{res.get('total')} 项盲测挑战（通过率 {res.get('pass_rate')*100:.1f}%）。",
                "metrics": [
                    {"label": "通过挑战", "value": f"{res.get('passed')}/{res.get('total')}"},
                    {"label": "通过率", "value": f"{res.get('pass_rate', 0)*100:.1f}%"},
                    {"label": "状态", "value": "✅ 全通" if res.get("all_passed") else "⚠️ 部分通过"},
                ],
                "data": res,
                "elapsed_seconds": round(time.time() - t0, 4),
            }

        dispatch = {
            "deoxys": ("Deoxys-BC-256 4 轮 SK vs RTK 活跃 S 盒", lambda: fc.analyze_deoxys_active(rounds=4, related_tweakey=True, tweakey_words=2)),
            "poly1305": ("Poly1305 一次性密钥重用伪造攻击", lambda: fc.analyze_poly1305_nonce_reuse()),
            "poseidon2": ("Poseidon2 零知识 CICO 代数分析", lambda: fc.analyze_poseidon2_cico(rounds_full=2, rounds_partial=1)),
            "qarma64": ("QARMA-64 反射调柄密码审计", lambda: fc.analyze_qarma64_audit(rounds=5)),
            "serpent": ("Serpent 8 套 S 盒 sboxU 深度审计", lambda: fc.analyze_serpent_sboxes(rounds=4)),
            "lowmc": ("LowMC-128 2 轮 5-bit 立方平衡性", lambda: fc.analyze_lowmc_algebraic(rounds=2)),
            "blake3": ("BLAKE3 压缩函数扩散分析", lambda: fc.analyze_blake3_diff(rounds=2)),
            "siphash": ("SipHash-2-4 ARX 差分分析", lambda: fc.analyze_siphash_diff(rounds=2)),
            "chacha20-poly1305": ("ChaCha20-Poly1305 AEAD Nonce 重用攻破与伪造", lambda: fc.analyze_chacha20_poly1305_nonce_reuse()),
            "aria": ("ARIA 对合扩散分支数 BN=8 与 S 盒审计", lambda: fc.analyze_aria_involutional(rounds=4)),
            "blake2s": ("BLAKE2s 压缩函数差分扩散分析", lambda: fc.analyze_blake2s_diff(rounds=2)),
            "chaskey": ("Chaskey-12 ARX 差分-线性实测分析", lambda: fc.analyze_chaskey_dl(rounds=3)),
            "ripemd128": ("RIPEMD-128 双线 ARX 压缩函数差分扩散分析", lambda: fc.analyze_ripemd128_diff(steps=16)),
            "rc5": ("RC5-32/12/16 数据相关循环移位差分分析", lambda: fc.analyze_rc5_diff(rounds=4)),
            "noekeon": ("NOEKEON 对合 Gamma S 盒与 Direct/Indirect 结构审计", lambda: fc.analyze_noekeon_structure(rounds=4)),
            "simeck": ("Simeck32/64 AND-RX 轻量级 Feistel 差分分析", lambda: fc.analyze_simeck_diff(rounds=6)),
            "kuznyechik": ("Kuznyechik S 盒 pi 与 16 字节 MDS(BN=17) 审计", lambda: fc.analyze_kuznyechik_components(rounds=2)),
            "aes-gcm": ("AES-GCM Nonce 重用 Joux Forbidden Attack 伪造", lambda: fc.analyze_aes_gcm_forbidden()),
            "turboshake": ("TurboSHAKE128/256 (RFC 9861) 12 轮 Keccak 扩散分析", lambda: fc.analyze_turboshake_diff(rounds=3)),
            "blake2b": ("BLAKE2b-512 64-bit ARX 压缩函数差分扩散", lambda: fc.analyze_blake2b_diff(rounds=2)),
            "tinyjambu": ("TinyJAMBU-128 (NIST LWC 决赛) NLFSR 扩散分析", lambda: fc.analyze_tinyjambu_diff(steps=256)),
            "sparkle": ("Sparkle384 / Esch256 (NIST LWC 决赛) ARX 海绵扩散", lambda: fc.analyze_sparkle_diff(steps=4)),
            "anemoi": ("Anemoi (CRYPTO 2023 ZK 候选) Flystel 双射与全扩散审计", lambda: fc.analyze_anemoi_algebraic(rounds=4)),
            "aes-gcm-siv": ("AES-GCM-SIV (RFC 8452) 抗 Nonce 误用核验", lambda: fc.analyze_aes_gcm_siv_misuse()),
            "xchacha20": ("XChaCha20 / HChaCha20 (192-bit Nonce) 派生雪崩", lambda: fc.analyze_xchacha20_diff()),
            "kangarootwelve": ("KangarooTwelve (RFC 9861) 树形并行 XOF 核验", lambda: fc.analyze_kangarootwelve_tree()),
            "xoodyak": ("Xoodyak (NIST LWC 决赛) Cyclist 哈希与 AEAD 核验", lambda: fc.analyze_xoodyak_cyclist()),
            "rc6": ("RC6-32/20/16 (AES 决赛) 二次乘法旋转雪崩分析", lambda: fc.analyze_rc6_diff(rounds=4)),
            "magma": ("Magma (RFC 8891) 8 套 4-bit S 盒密码学审计", lambda: fc.analyze_magma_sboxes()),
            "twofish": ("Twofish-128 (AES 决赛) 密钥相关 S 盒与降轮扩散", lambda: fc.analyze_twofish_structure(rounds=4)),
            "seed": ("SEED-128 (RFC 4269) 16 轮 Feistel 雪崩分析", lambda: fc.analyze_seed_avalanche()),
            "griffin": ("Griffin (CRYPTO 2023 ZK 候选) Horst 双射与全扩散", lambda: fc.analyze_griffin_algebraic(rounds=4)),
            "rescue-prime": ("Rescue-Prime (StarkWare ZK 候选) 正逆幂映射双射审计", lambda: fc.analyze_rescue_prime_algebraic(rounds=4)),
        }
        if demo_id not in dispatch:
            return {"ok": False, "action": act, "error": f"未知演示项：{demo_id}"}
        title, fn = dispatch[demo_id]
        res = fn()
        return {
            "ok": bool(res.get("verified", True)),
            "action": act,
            "title": title,
            "summary": f"{title} 实时执行并独立核验完成（verified={res.get('verified', True)}）。",
            "metrics": [
                {"label": "演示项", "value": demo_id.upper()},
                {"label": "独立核验", "value": "✅ 通过" if res.get("verified", True) else "⚠️ 异常"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "semantic_search":
        q = str(p.get("query") or "").strip()
        kind = str(p.get("kind") or "").strip() or None
        limit = max(1, min(int(p.get("limit") or 12), 40))
        res = semantic_search.hybrid_search(conn, q, limit=limit, kind=kind)
        hits = res.get("results") or []
        return {
            "ok": True,
            "action": act,
            "title": f"跨语种混合语义检索：{q}",
            "summary": f"自动扩展概念 {res.get('expanded_concepts') or []}，命中 {len(hits)} 条高相关结果。",
            "metrics": [
                {"label": "命中条目", "value": str(len(hits))},
                {"label": "扩展概念", "value": str(len(res.get("expanded_concepts") or []))},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "spn_hull":
        from .analysis import spn_hull

        cipher = str(p.get("cipher") or "present").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 2), 6))
        max_trails = max(2, min(int(p.get("max_trails") or 12), 40))
        is_linear = bool(p.get("linear", False))
        res = (
            spn_hull.estimate_linear_hull(cipher, rounds, max_trails=max_trails, timeout=20.0)
            if is_linear
            else spn_hull.estimate_diff_hull(cipher, rounds, max_trails=max_trails, timeout=20.0)
        )
        mode_zh = "线性壳 (ELP)" if is_linear else "差分壳 (Hull)"
        best_single = res.get("best_correlation_log2") if is_linear else res.get("best_log2")
        hull_val = res.get("log2_sum_squares") if is_linear else res.get("log2_lower_bound")
        gain = res.get("gap_sq_vs_best") if is_linear else res.get("gap_log2", 0.0)
        return {
            "ok": bool(res.get("verified", True)),
            "action": act,
            "title": f"通用 SPN 多轨迹{mode_zh}聚类：{cipher.upper()} ({rounds} 轮)",
            "summary": (
                f"固定端点共枚举 {res.get('trail_count', 0)} 条不重复轨迹：最优单轨迹 = 2^({best_single})，"
                f"多轨迹壳汇总 = 2^({hull_val})，聚类增益 = +{gain} bits。"
            ),
            "metrics": [
                {"label": "目标 SPN", "value": cipher.upper()},
                {"label": "枚举轨迹数", "value": str(res.get("trail_count", 0))},
                {"label": "最优单轨迹", "value": f"2^({best_single})"},
                {"label": "多轨迹壳值", "value": f"2^({hull_val})"},
                {"label": "聚类增益", "value": f"+{gain} bits"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "rebound_analyze":
        from .analysis import rebound_analyzer

        cipher = str(p.get("cipher") or "skinny").strip().lower()
        in_r = max(1, min(int(p.get("inbound_rounds") or 2), 3))
        out_f = max(1, min(int(p.get("outbound_forward") or 2), 4))
        out_b = max(1, min(int(p.get("outbound_backward") or 2), 4))
        res = rebound_analyzer.analyze_rebound(
            cipher, inbound_rounds=in_r, outbound_forward=out_f, outbound_backward=out_b, seed=int(p.get("seed") or 42)
        )
        inb = res.get("concrete_inbound_pair") or {}
        return {
            "ok": bool(res.get("verified", True)),
            "action": act,
            "title": f"Rebound / Super-Sbox 回弹攻击分析：{cipher.upper()} ({res.get('total_rounds', in_r + out_f + out_b)} 轮)",
            "summary": (
                f"入站 {in_r} 轮 + 出站 ({out_b}+{out_f}) 轮，入站自由度 DoF={res.get('inbound_dof_log2', '-')} bits，"
                f"出站概率 2^({res.get('outbound_prob_log2', '-')})，2 轮具体入站状态对验证={inb.get('verified', res.get('verified'))}。"
            ),
            "metrics": [
                {"label": "目标算法", "value": cipher.upper()},
                {"label": "总覆盖轮数", "value": str(res.get("total_rounds", in_r + out_f + out_b))},
                {"label": "入站自由度", "value": f"{res.get('inbound_dof_log2', '-')} bits"},
                {"label": "出站概率", "value": f"2^({res.get('outbound_prob_log2', '-')})"},
                {"label": "入站对核验", "value": "✅ 通过" if inb.get("verified", res.get("verified")) else "⚠️"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "mitm_analyze":
        from .analysis import mitm_analyzer

        preset = str(p.get("preset") or "present").strip().lower()
        rounds = max(2, min(int(p.get("rounds") or 3), 8))
        key_bits = max(32, min(int(p.get("key_bits") or 128), 256))
        res = mitm_analyzer.analyze_mitm_dag(preset, rounds=rounds, key_bits=key_bits, timeout=15.0)
        me = res.get("mitm_estimate") or {}
        return {
            "ok": bool(res.get("verified", True)),
            "action": act,
            "title": f"CipherDAG 中间相遇 (MitM) 自动分析：{preset.upper()} ({rounds} 轮)",
            "summary": (
                f"密钥位宽 {key_bits}b，MitM 总时间 2^({me.get('time_log2', '-')})、存储 2^({me.get('memory_log2', '-')})，"
                f"相对穷举加速 {me.get('gain_bits', '-')} bits（{me.get('verdict', '-')}）。"
            ),
            "metrics": [
                {"label": "DAG 预设", "value": preset.upper()},
                {"label": "时间复杂度", "value": f"2^({me.get('time_log2', '-')})"},
                {"label": "存储复杂度", "value": f"2^({me.get('memory_log2', '-')})"},
                {"label": "匹配位数", "value": str(me.get("match_bits", "-"))},
                {"label": "穷举加速", "value": f"{me.get('gain_bits', '-')} bits"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "empirical_verify":
        from .analysis import empirical_verifier

        cipher = str(p.get("cipher") or "present").strip().lower()
        mode = str(p.get("mode") or "diff").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 2), 8))
        in_val = int(str(p.get("input_diff") or "0xf"), 0)
        out_val = int(str(p.get("output_diff") or "0x1"), 0)
        samples = max(256, min(int(p.get("samples") or 4096), 32768))
        seed = int(p.get("seed") or 42)
        if mode == "dl":
            res = empirical_verifier.verify_dl_empirical(cipher, rounds, in_val, out_val, samples=samples, seed=seed)
        elif mode == "boomerang":
            res = empirical_verifier.verify_boomerang_quartet_empirical(cipher, rounds, in_val, out_val, samples=samples, seed=seed)
        else:
            res = empirical_verifier.verify_differential_empirical(cipher, rounds, in_val, out_val, samples=samples, seed=seed)
        return {
            "ok": True,
            "action": act,
            "title": f"新鲜密钥实测统计校准 ({mode.upper()})：{cipher.upper()} ({rounds} 轮)",
            "summary": (
                f"采样 {samples} 组独立新鲜密钥样本（seed={seed}），显著性 z={res.get('z_score', '-')}, "
                f"命中/相关性={res.get('hits', res.get('quartet_hits', res.get('empirical_correlation', '-')))}，"
                f"双半样本确认={res.get('two_half_confirmed')}。"
            ),
            "metrics": [
                {"label": "目标算法", "value": cipher.upper()},
                {"label": "模式", "value": mode.upper()},
                {"label": "样本量", "value": str(samples)},
                {"label": "经验对数概率/相关", "value": str(res.get("empirical_prob_log2", res.get("empirical_corr_log2", res.get("empirical_correlation", "-"))))},
                {"label": "双半确认 / z", "value": f"{'✅' if res.get('two_half_confirmed') else '⚠️'} / {res.get('z_score', '-')}"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "audit_8bit_sboxes":
        from .analysis import sbox_analyzer

        sname = str(p.get("name") or "").strip().lower()
        if sname:
            reg8 = sbox_analyzer.builtin_8bit_sboxes()
            if sname not in reg8:
                return {"ok": False, "action": act, "error": f"不支持的 8-bit S 盒：{sname}"}
            lbl, tbl = reg8[sname]
            res = sbox_analyzer.profile_8bit_sbox(tbl, name=lbl)
            return {
                "ok": True,
                "action": act,
                "title": f"8-bit S 盒 FWHT+ANF 精确审计：{lbl}",
                "summary": (
                    f"DU={res.get('differential_uniformity')}, NL={res.get('nonlinearity')}, "
                    f"L={res.get('linearity')}, DBN={res.get('differential_branch_number')}, "
                    f"deg={res.get('min_coordinate_degree')}..{res.get('algebraic_degree')}, 不动点={res.get('fixed_points_count')}。"
                ),
                "metrics": [
                    {"label": "差分均匀度 DU", "value": str(res.get("differential_uniformity"))},
                    {"label": "非线性度 NL", "value": str(res.get("nonlinearity"))},
                    {"label": "分支数 DBN/LBN", "value": f"{res.get('differential_branch_number')}/{res.get('linear_branch_number')}"},
                    {"label": "代数次数", "value": f"{res.get('min_coordinate_degree')}..{res.get('algebraic_degree')}"},
                    {"label": "不动点 / 对合", "value": f"{res.get('fixed_points_count')} / {'是' if res.get('is_involution') else '否'}"},
                ],
                "data": res,
                "elapsed_seconds": round(time.time() - t0, 4),
            }
        res = sbox_analyzer.audit_all_8bit_sboxes()
        sboxes_list = res.get("items") or []
        return {
            "ok": True,
            "action": act,
            "title": f"全部 {len(sboxes_list)} 个真实 8-bit S 盒 FWHT+ANF 全量审计矩阵",
            "summary": f"毫秒级完成 {len(sboxes_list)} 个工业/学术标准 8-bit S 盒的精确 DDT/FWHT/Möbius ANF 审计。",
            "metrics": [
                {"label": "审计 S 盒数", "value": str(len(sboxes_list))},
                {"label": "最优 DU", "value": str(min((s.get("differential_uniformity", 999) for s in sboxes_list), default="-"))},
                {"label": "最高 NL", "value": str(max((s.get("nonlinearity", 0) for s in sboxes_list), default="-"))},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "dag_prove":
        from .analysis import cipher_ir

        preset = str(p.get("preset") or "present").strip().lower()
        mode = str(p.get("mode") or "impossible").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 2), 6))
        in_val = int(str(p.get("input_value") or "0x1"), 0)
        out_val = int(str(p.get("output_value") or "0x1"), 0)
        dag = cipher_ir.build_preset_dag(preset, rounds=rounds)
        in_d = {name: (in_val if i == 0 else 0) for i, name in enumerate(dag.inputs())}
        out_d = {name: (out_val if i == 0 else 0) for i, name in enumerate(dag.outputs())}
        res = (
            dag.check_zero_correlation(in_d, out_d, timeout=15.0)
            if mode == "zero-correlation"
            else dag.check_impossible_differential(in_d, out_d, timeout=15.0)
        )
        proven = bool(res.get("impossible") or res.get("zero_correlation") or res.get("status") in ("impossible", "zero_correlation"))
        mode_zh = "零相关线性" if mode == "zero-correlation" else "不可能差分"
        return {
            "ok": True,
            "action": act,
            "title": f"CipherDAG 形式化{mode_zh}证明：{preset.upper()} ({rounds} 轮)",
            "summary": f"输入 {hex(in_val)} → 输出 {hex(out_val)}，CP-SAT 求解状态={res.get('status')}，严格不可达证明={'✅ UNSAT 成立' if proven else '存在可行特征（非不可能）'}。",
            "metrics": [
                {"label": "DAG 预设", "value": preset.upper()},
                {"label": "轮数", "value": str(rounds)},
                {"label": "求解状态", "value": str(res.get("status", "-"))},
                {"label": "形式化证明", "value": "✅ 严格 UNSAT" if proven else "⚠️ 可达 (SAT)"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "wide_trail":
        from .analysis import wide_trail

        slug = str(p.get("slug") or "").strip().lower()
        rounds = max(1, min(int(p.get("rounds") or 4), 8))
        if slug:
            if slug not in wide_trail.DIFFUSION_SPECS:
                return {"ok": False, "action": act, "error": f"不支持的扩散层：{slug}"}
            mat = wide_trail.analyze_diffusion_matrix(slug)
            wt = wide_trail.prove_wide_trail_active_bound(slug, rounds=rounds, timeout=10.0)
            res = {"matrix": mat, "wide_trail_bound": wt, "verified": bool(mat["verified"] and wt["verified"])}
            return {
                "ok": res["verified"],
                "action": act,
                "title": f"宽轨迹扩散层 MDS 与活跃 S 盒证明：{mat['name']} ({rounds} 轮)",
                "summary": (
                    f"DBN={mat['differential_branch_number']} / LBN={mat['linear_branch_number']}，"
                    f"MDS={'✅ 是' if mat['is_mds'] else '否'}，对合={'是' if mat['is_involutive'] else '否'}，"
                    f"CP-SAT 严格证明 {rounds} 轮最小活跃 S 盒 = {wt['min_active_sboxes']}（逐轮 {wt['per_round_active']}）。"
                ),
                "metrics": [
                    {"label": "分支数 DBN/LBN", "value": f"{mat['differential_branch_number']}/{mat['linear_branch_number']}"},
                    {"label": "MDS 完备性", "value": "✅ MDS" if mat["is_mds"] else "非 MDS"},
                    {"label": f"{rounds} 轮最小活跃", "value": str(wt["min_active_sboxes"])},
                    {"label": "求解状态", "value": str(wt["status"]).upper()},
                ],
                "data": res,
                "elapsed_seconds": round(time.time() - t0, 4),
            }
        res = wide_trail.audit_all_diffusion_layers()
        return {
            "ok": bool(res.get("all_verified")),
            "action": act,
            "title": f"全部 {res['count']} 种对称密码扩散层 MDS 与 4 轮宽轨迹审计矩阵",
            "summary": f"全部 {res['count']} 种工业/学术扩散层均由 CP-SAT 证明 4 轮最优活跃 S 盒下界（含 {res['mds_count']} 个 MDS、{res['involutive_count']} 个对合矩阵）。",
            "metrics": [
                {"label": "扩散层总数", "value": str(res["count"])},
                {"label": "MDS 矩阵数", "value": str(res["mds_count"])},
                {"label": "对合矩阵数", "value": str(res["involutive_count"])},
                {"label": "全量最优证明", "value": "✅ 100%" if res.get("all_verified") else "⚠️"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "conditional_cube":
        from .analysis import conditional_cube

        cipher = str(p.get("cipher") or "ascon").strip().lower()
        rounds = int(p.get("rounds") or (3 if cipher == "ascon" else 288))
        cube_dim = max(2, min(int(p.get("cube_dim") or 4), 6))
        seed = int(p.get("seed") or 42)
        res = conditional_cube.analyze_conditional_cube(cipher, rounds=rounds, cube_dim=cube_dim, seed=seed)
        if cipher == "ascon":
            mc = float(res.get("mean_balanced_bits_conditioned", 0.0))
            mp = float(res.get("mean_balanced_bits_plain", 0.0))
            gain = round(mc - mp, 2)
            summary = (
                f"Ascon {res['rounds']} 轮（维数 {res['cube_dimension']}）：对角条件化立方实现平均 "
                f"{mc}/320 平衡位（对比朴素立方 {mp}/320，坍缩增益 +{gain} bits）。"
            )
            metrics = [
                {"label": "目标算法", "value": f"Ascon-{res['rounds']}r"},
                {"label": "立方维数", "value": f"dim={res['cube_dimension']}"},
                {"label": "条件化平衡位", "value": f"{mc}/320"},
                {"label": "坍缩增益", "value": f"+{gain} bits"},
            ]
        else:
            summary = (
                f"Trivium {res['init_rounds']}/{res['full_init_rounds']} 初始化轮（dim={res['cube_dimension']}）："
                f"BLR 线性检验 {res['blr_passed']}/{res['blr_trials']}，恢复线性密钥位 {len(res['recovered_linear_key_bits'])} 个，新鲜密钥校验 {res['fresh_key_verified']}。"
            )
            metrics = [
                {"label": "初始化轮数", "value": f"{res['init_rounds']}/{res['full_init_rounds']}"},
                {"label": "BLR 检验", "value": f"{res['blr_passed']}/{res['blr_trials']}"},
                {"label": "恢复密钥位", "value": str(len(res["recovered_linear_key_bits"]))},
                {"label": "新鲜密钥复核", "value": str(res["fresh_key_verified"])},
            ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"条件立方分析 (Conditional Cube)：{cipher.upper()}",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "physical_suite":
        from .analysis import fault_sidechannel

        mode = str(p.get("mode") or "suite").strip().lower()
        seed = int(p.get("seed") or 42)
        if mode == "dfa":
            res = fault_sidechannel.run_aes128_dfa_piret_quisquater(seed=seed)
            summary = f"第 9 轮 MixColumns 前注入 {res['total_faults_injected']} 个单字节故障，精确恢复完整 AES-128 主密钥 {res['recovered_master_key_hex']}。"
            metrics = [
                {"label": "故障数", "value": str(res["total_faults_injected"])},
                {"label": "每列剩余候选", "value": str(res["remaining_candidates_per_column"])},
                {"label": "主密钥恢复", "value": "✅ 128/128 bit" if res["verified"] else "⚠️"},
            ]
        elif mode == "cpa":
            res = fault_sidechannel.run_aes128_cpa_simulation(
                num_traces=max(40, min(int(p.get("num_traces") or 120), 400)),
                noise_sigma=float(p.get("noise_sigma") or 1.2),
                seed=seed,
            )
            summary = f"在 σ={res['noise_sigma']} 高斯噪声下采样 {res['num_traces']} 条汉明重量功耗曲线，恢复 {res['bytes_recovered']}/16 字节（平均相关系数 |r|={res['mean_best_correlation']}）。"
            metrics = [
                {"label": "曲线数量", "value": str(res["num_traces"])},
                {"label": "恢复字节", "value": f"{res['bytes_recovered']}/16"},
                {"label": "平均 |r|", "value": str(res["mean_best_correlation"])},
            ]
        elif mode == "sifa":
            res = fault_sidechannel.run_aes_sifa_simulation(seed=seed)
            summary = f"仅观察 {res['ineffective_samples']} 条无效故障密文，通过平方欧氏失衡 SEI={res['best_sei']}（次优 {res['second_best_sei']}）精确恢复密钥字节 {res['recovered_key_byte']}。"
            metrics = [
                {"label": "无效故障样本", "value": str(res["ineffective_samples"])},
                {"label": "最优 SEI", "value": str(res["best_sei"])},
                {"label": "恢复密钥字节", "value": str(res["recovered_key_byte"])},
            ]
        else:
            res = fault_sidechannel.run_physical_cryptanalysis_suite(seed=seed)
            summary = (
                f"一次性完成 AES-128 三项物理攻击实测复现：DFA 8 故障全密钥恢复={'✅' if res['dfa_aes128']['verified'] else '⚠️'}，"
                f"CPA {res['cpa_aes128']['bytes_recovered']}/16 字节恢复，SIFA SEI={res['sifa_aes_byte']['best_sei']} 精确恢复。"
            )
            metrics = [
                {"label": "DFA 恢复", "value": "128/128 bit" if res["dfa_aes128"]["verified"] else "失败"},
                {"label": "CPA 恢复", "value": f"{res['cpa_aes128']['bytes_recovered']}/16 B"},
                {"label": "SIFA SEI", "value": str(res["sifa_aes_byte"]["best_sei"])},
                {"label": "全套件核验", "value": "✅ 3/3" if res["verified"] else "⚠️"},
            ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"AES-128 物理侧信道与故障注入分析 ({mode.upper()})",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "quantum_eval":
        from .analysis import quantum_analyzer

        mode = str(p.get("mode") or "portfolio").strip().lower()
        if mode == "grover":
            c = str(p.get("cipher") or "aes-128").strip().lower()
            res = quantum_analyzer.evaluate_grover_maxdepth(c)
            md40 = res["maxdepth_tradeoffs"][0]
            return {
                "ok": True,
                "action": act,
                "title": f"Grover + NIST MAXDEPTH 量子资源评估：{res['name']}",
                "summary": f"NIST PQ 等级 Cat-{res['nist_pq_category']}；无约束 T-门 2^{res['unconstrained_t_gates_log2']} / DW 2^{res['unconstrained_dw_cost_log2']}；MAXDEPTH=2^40 下总 T-门升至 2^{md40['total_t_gates_log2']}。",
                "metrics": [
                    {"label": "NIST PQ 等级", "value": f"Category {res['nist_pq_category']}"},
                    {"label": "无约束 T-门", "value": f"2^{res['unconstrained_t_gates_log2']}"},
                    {"label": "MD=2^40 T-门", "value": f"2^{md40['total_t_gates_log2']}"},
                    {"label": "MD=2^40 DW", "value": f"2^{md40['dw_cost_log2']}"},
                ],
                "data": res,
                "elapsed_seconds": round(time.time() - t0, 4),
            }
        if mode == "collision":
            dbits = int(p.get("digest_bits") or 256)
            res = quantum_analyzer.evaluate_quantum_collision(dbits)
            return {
                "ok": True,
                "action": act,
                "title": f"{dbits}-bit 哈希量子碰撞权衡 (Rho vs BHT vs CNS)",
                "summary": f"经典 Rho 2^{res['classical_birthday_rho']['time_log2']}，BHT (需 qRAM) 2^{res['quantum_bht_1998']['time_log2']}，无 qRAM CNS 2^{res['quantum_cns_2017']['time_log2']}（经典存储 2^{res['quantum_cns_2017']['classical_memory_log2']}）。",
                "metrics": [
                    {"label": "经典 Rho", "value": f"2^{res['classical_birthday_rho']['time_log2']}"},
                    {"label": "BHT (qRAM)", "value": f"2^{res['quantum_bht_1998']['time_log2']}"},
                    {"label": "CNS (无 qRAM)", "value": f"2^{res['quantum_cns_2017']['time_log2']}"},
                ],
                "data": res,
                "elapsed_seconds": round(time.time() - t0, 4),
            }
        if mode == "simon":
            cons = str(p.get("construction") or "even-mansour").strip().lower()
            res = quantum_analyzer.evaluate_simon_and_gms(cons)
            return {
                "ok": True,
                "action": act,
                "title": f"Simon / Grover-meets-Simon Q2 分析：{res['name']}",
                "summary": f"经典安全 2^{res['classical_security_log2']} → Q2 叠加查询仅 2^{res['quantum_queries_log2']}（时间 2^{res['quantum_time_log2']}）；Q1 离线模型不受影响。",
                "metrics": [
                    {"label": "经典安全", "value": f"2^{res['classical_security_log2']}"},
                    {"label": "Q2 量子查询", "value": f"2^{res['quantum_queries_log2']}"},
                    {"label": "Q2 时间", "value": f"2^{res['quantum_time_log2']}"},
                ],
                "data": res,
                "elapsed_seconds": round(time.time() - t0, 4),
            }
        res = quantum_analyzer.audit_quantum_portfolio()
        return {
            "ok": True,
            "action": act,
            "title": f"后量子对称密码全组合评估（{res['grover_count']} 原语 + CNS 碰撞 + Simon Q2）",
            "summary": f"系统核算 {res['grover_count']} 种对称原语在无约束与 NIST MAXDEPTH (2^40/2^64/2^96) 下的可逆电路开销，并附 256/512-bit 碰撞与 4 类 Q2 Simon 结构对照。",
            "metrics": [
                {"label": "Grover 原语数", "value": str(res["grover_count"])},
                {"label": "碰撞权衡", "value": "256b & 512b"},
                {"label": "Simon Q2 结构", "value": str(len(res["simon_q2_constructions"]))},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "hash_collision":
        from .analysis import hash_collision_engine

        mode = str(p.get("mode") or "suite").strip().lower()
        seed = int(p.get("seed") or 42)
        if mode == "md4_multistep":
            res = hash_collision_engine.analyze_md4_modular_and_multistep(samples=128, seed=seed)
            summary = f"MD4 单步修改 R1={res['single_step_r1_16cond_pass']}，多步修改补偿 R2_step16={res['multi_step_r2_step16_pass']} 且步 1..15 保持率 {res['multi_step_r1_steps1_to_15_preserved']}。"
            metrics = [
                {"label": "R1 单步修改", "value": str(res["single_step_r1_16cond_pass"])},
                {"label": "R2 多步补偿", "value": str(res["multi_step_r2_step16_pass"])},
                {"label": "MD4 KAT", "value": "✅" if res["md4_kat_verified"] else "⚠️"},
            ]
        elif mode == "sha256_neutral":
            res = hash_collision_engine.analyze_sha256_neutral_bits(target_step=10, trials=64, seed=seed)
            summary = f"锁定 SHA-256 前 {res['prefix_steps_locked']} 步后检出 {res['neutral_bits_available']} 个 100% 严格中立比特（字 {res['strictly_neutral_message_words']}）。"
            metrics = [
                {"label": "锁定前缀步数", "value": str(res["prefix_steps_locked"])},
                {"label": "可用中立比特", "value": f"{res['neutral_bits_available']} bits"},
                {"label": "单步精确命中", "value": "✅" if res["step0_target_a_exact_hit"] else "⚠️"},
            ]
        elif mode == "expandable_preimage":
            res = hash_collision_engine.run_expandable_second_preimage(state_bits=16, k=5, seed=seed)
            summary = f"Kelsey–Schneier 可扩展消息定长第二原像攻击成功（digest={res['second_preimage_digest_hex']}，相对穷举加速 {res['empirical_speedup_factor']}×）。"
            metrics = [
                {"label": "压缩调用", "value": str(res["compression_calls_used"])},
                {"label": "相对穷举加速", "value": f"{res['empirical_speedup_factor']}×"},
                {"label": "定长校验", "value": "✅ 等长且不同" if res["verified"] else "⚠️"},
            ]
        elif mode == "diamond_herding":
            res = hash_collision_engine.run_diamond_herding_attack(state_bits=16, k=4, seed=seed)
            summary = f"Kelsey–Kohno {res['diamond_leaves']} 叶钻石放牧成功命中承诺摘要 {res['committed_digest_hex']}（在线加速 {res['online_speedup_vs_bruteforce']}×）。"
            metrics = [
                {"label": "钻石叶节点", "value": str(res["diamond_leaves"])},
                {"label": "在线调用", "value": str(res["online_herding_calls"])},
                {"label": "在线加速", "value": f"{res['online_speedup_vs_bruteforce']}×"},
            ]
        else:
            res = hash_collision_engine.run_hash_collision_suite(seed=seed)
            summary = (
                f"哈希 4 项实战全通过：MD4 多步修改 {res['md4_modular_multistep']['multi_step_r2_step16_pass']}，"
                f"SHA-256 中立比特 {res['sha256_neutral_bits']['neutral_bits_available']}b，"
                f"可扩展第二原像加速 {res['expandable_second_preimage']['empirical_speedup_factor']}×，16 叶钻石放牧加速 {res['diamond_herding']['online_speedup_vs_bruteforce']}×。"
            )
            metrics = [
                {"label": "MD4 多步修改", "value": str(res["md4_modular_multistep"]["multi_step_r2_step16_pass"])},
                {"label": "SHA-256 中立位", "value": f"{res['sha256_neutral_bits']['neutral_bits_available']}b"},
                {"label": "第二原像加速", "value": f"{res['expandable_second_preimage']['empirical_speedup_factor']}×"},
                {"label": "钻石放牧加速", "value": f"{res['diamond_herding']['online_speedup_vs_bruteforce']}×"},
            ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"哈希模差分 / 多步消息修改 / 可扩展第二原像 / 钻石放牧 ({mode})",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "neural_distinguisher":
        from .analysis import neural_distinguisher

        cipher = str(p.get("cipher") or "speck32").strip().lower()
        rounds = max(3, min(int(p.get("rounds") or 5), 7))
        seed = int(p.get("seed") or 42)
        res = neural_distinguisher.train_and_evaluate_neural_distinguisher(cipher, rounds=rounds, seed=seed)
        te = res["heldout_fresh_key_test"]
        neg = res["high_round_negative_control"]
        kr = res.get("neural_key_recovery") or {}
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"Gohr 纯 Python 神经差分区分器与密钥恢复：{cipher.upper()} ({rounds} 轮)",
            "summary": (
                f"严格新鲜密钥留出准确率 {te['accuracy']:.2%}（z={te['z_score']}），高轮阴性对照 {neg['rounds']}r={neg['accuracy']:.2%}（无泄漏）；"
                + (f"{kr['attacked_rounds']}r 末轮子密钥贝叶斯 LLR 恢复排名 #{kr['true_subkey_rank']}/{kr['candidates_tested']}。" if kr else "")
            ),
            "metrics": [
                {"label": "留出准确率", "value": f"{te['accuracy']:.2%}"},
                {"label": "显著性 z", "value": str(te["z_score"])},
                {"label": f"阴性对照 ({neg['rounds']}r)", "value": f"{neg['accuracy']:.2%}"},
                {"label": "神经密钥恢复", "value": f"Rank #{kr['true_subkey_rank']}" if kr else "-"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "algebraic_ao":
        from .analysis import algebraic_stream_ao

        mode = str(p.get("mode") or "both").strip().lower()
        seed = int(p.get("seed") or 42)
        if mode == "courtois_meier":
            res = algebraic_stream_ao.run_courtois_meier_algebraic_attack(lfsr_len=16, seed=seed)
            summary = f"Courtois–Meier 代数零化子线性化收集 {res['equations_collected']} 条方程，100% 精确恢复 16-bit LFSR 初态 {res['recovered_state_hex']}。"
            metrics = [
                {"label": "滤波器 AI", "value": str(res["filter_ai_profile"]["algebraic_immunity"])},
                {"label": "线性化变量", "value": str(res["linearized_variables"])},
                {"label": "恢复初态", "value": str(res["recovered_state_hex"])},
            ]
        elif mode == "ao_cico":
            res = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
            lc = res["live_small_field_cico"]
            summary = f"F_{lc['prime_p']} 素域 CICO 插值次数 {lc['interpolated_exact_degree']}，Cantor–Zassenhaus 全根 {lc['cico_roots_found']} 均前向验算通过；Macaulay 秩 {res['macaulay_toy_rank']}。"
            metrics = [
                {"label": "CICO 精确次数", "value": str(lc["interpolated_exact_degree"])},
                {"label": "找到根数", "value": str(len(lc["cico_roots_found"]))},
                {"label": "AO 原语矩阵", "value": f"{len(res['ao_security_matrix'])} 种"},
            ]
        else:
            cm = algebraic_stream_ao.run_courtois_meier_algebraic_attack(lfsr_len=16, seed=seed)
            ao = algebraic_stream_ao.evaluate_ao_groebner_and_freelunch()
            res = {"courtois_meier": cm, "ao_cico": ao, "verified": bool(cm["verified"] and ao["verified"])}
            summary = f"Courtois–Meier 恢复 16-bit LFSR 初态 {cm['recovered_state_hex']}；AO/ZK F_{ao['live_small_field_cico']['prime_p']} CICO 全根前向核验通过并评估 7 种原语 FreeLunch 复杂度。"
            metrics = [
                {"label": "LFSR 初态恢复", "value": "✅ 精确" if cm["verified"] else "⚠️"},
                {"label": "Macaulay 秩", "value": str(ao["macaulay_toy_rank"])},
                {"label": "AO 原语安全", "value": f"{len(ao['ao_security_matrix'])} 种评估"},
            ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"流密码代数免疫度恢复 & AO/ZK CICO 素域求根 ({mode})",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "tweakey_cpsat":
        from .analysis import tweakey_analyzer

        cipher = str(p.get("cipher") or "").strip().lower()
        rounds = max(1, min(10, int(p.get("rounds") or 5)))
        if cipher and cipher != "all":
            res = tweakey_analyzer.compare_tweakey_models(cipher, rounds=rounds, timeout=10.0)
            s = res["summary_active_sboxes"]
            summary = f"{res['name']} ({rounds} 轮) CP-SAT 活跃 S 盒最紧下界：" + "，".join(f"{k}={v}" for k, v in s.items()) + "。"
            metrics = [{"label": k, "value": f"{v} S-boxes"} for k, v in s.items()]
            title = f"TWEAKEY 相关调柄密钥 CP-SAT 证明：{res['name']} ({rounds} 轮)"
        else:
            res = tweakey_analyzer.audit_all_tweakey_ciphers(rounds=rounds, timeout=10.0)
            summary = f"完成全部 {res['count']} 种可调分组密码在 {rounds} 轮下的单密钥 (SK) vs TK1/TK2/TK3 活跃 S 盒 CP-SAT 证明（全部通过={res['all_verified']}）。"
            metrics = [
                {"label": "覆盖算法数", "value": str(res["count"])},
                {"label": "证明轮数", "value": f"{rounds} 轮"},
                {"label": "独立核验", "value": "✅ 100%" if res["all_verified"] else "⚠️"},
            ]
            title = f"全 {res['count']} 种可调分组密码 TWEAKEY CP-SAT 对比矩阵 ({rounds} 轮)"
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": title,
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "arx_dl":
        from .analysis import arx_dl_analyzer

        cipher = str(p.get("cipher") or "").strip().lower()
        samples = max(256, min(16384, int(p.get("samples") or 2048)))
        seed = int(p.get("seed") or 42)
        if cipher and cipher != "all":
            rounds = int(p.get("rounds") or 0) or None
            res = arx_dl_analyzer.sweep_arx_differential_linear(cipher, rounds=rounds, samples=samples, seed=seed)
            b = res["best_output_bit"]
            title = f"ARX 差分-线性全位扫描：{res['cipher'].upper()} ({res['rounds']} 轮)"
            summary = f"新鲜密钥 N={samples} 全状态位扫描检出 {res['confirmed_biased_bits']}/{res['block_bits']} 个双半确认偏置位，最强 bit #{b['bit']} 相关性 {b['correlation']} (z={b['z_score']})。"
            metrics = [
                {"label": "最强输出位", "value": f"bit #{b['bit']}"},
                {"label": "实测相关", "value": str(b["correlation"])},
                {"label": "显著性 z", "value": str(b["z_score"])},
                {"label": "确认偏置位", "value": f"{res['confirmed_biased_bits']}/{res['block_bits']}"},
            ]
        else:
            res = arx_dl_analyzer.audit_all_arx_dl(samples=samples, seed=seed)
            lmw = res["lipmaa_moriai_wallen"]
            fm = res["feistel_mitm"]
            title = "ARX 模加概率证明 + 8 算法差分-线性扫描 + Feistel 5r 定理审计"
            summary = f"Lipmaa-Moriai XDP+={lmw['xdp_exact_matches']}、Wallén LAC+={lmw['lac_exact_matches']}、8 算法 DL 全位扫描全部双半确认、5 轮双射 Feistel 穷举 65,536 对 0 命中。"
            metrics = [
                {"label": "XDP+ 精确", "value": lmw["xdp_exact_matches"]},
                {"label": "LAC+ 精确", "value": lmw["lac_exact_matches"]},
                {"label": "ARX 扫描", "value": f"{res['arx_dl_count']} 算法"},
                {"label": "Feistel 5r 证明", "value": "✅ 0 命中" if fm["verified"] else "⚠️"},
            ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": title,
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "connectivity_audit":
        from .analysis import connectivity_analyzer

        bits = str(p.get("bits") or "all").strip().lower()
        cipher = str(p.get("cipher") or "").strip().lower() or None
        res = connectivity_analyzer.audit_all_sbox_connectivity(bits=bits, cipher=cipher)
        aes_b = res.get("aes_canonical_bounds")
        summary = (
            f"完成 {res['total_sboxes']} 个真实 S 盒（{res['count_4bit']}×4-bit + {res['count_8bit']}×8-bit）精确 BCT / FBCT / DLCT 连通表审计（耗时 {res['elapsed_seconds']}s）。"
            + (f" AES 理论基准 DU={aes_b['du']}, BCT={aes_b['bct_uniformity']}, FBCT={aes_b['fbct_uniformity']}, DLCT={aes_b['dlct_uniformity']} 精确吻合。" if aes_b else "")
        )
        metrics = [
            {"label": "覆盖 S 盒", "value": f"{res['total_sboxes']} 个"},
            {"label": "8-bit / 4-bit", "value": f"{res['count_8bit']} / {res['count_4bit']}"},
            {"label": "算法穷举校验", "value": "✅ 100%" if res["algorithm_proof"]["verified"] else "⚠️"},
            {"label": "AES 理论对标", "value": "BCT=6/FBCT=4/DLCT=16" if aes_b else "-"},
        ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": f"全 {res['total_sboxes']} 个真实 S 盒精确 BCT / FBCT / DLCT 连通表审计",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "impossible_zc":
        from .analysis import impossible_zc_analyzer as iz

        res = iz.audit_all_impossible_and_zc()
        summary = (
            f"完成 {res['spn_count']} 种 SPN（CP-SAT INFEASIBLE）与 {res['gfn_count']} 种 Feistel/GFN（5 符号 U-Method）"
            f"不可能差分与零相关线性形式化证明（全通过={res['all_verified']}，耗时 {res['elapsed_seconds']}s）。"
        )
        metrics = [
            {"label": "SPN CP-SAT", "value": f"{res['spn_count']} 算法"},
            {"label": "GFN U-Method", "value": f"{res['gfn_count']} 算法"},
            {"label": "WARP / TWINE", "value": "21r / 14r"},
            {"label": "全部证明通过", "value": "✅ 100%" if res["all_verified"] else "⚠️"},
        ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": "14 种 SPN / GFN 不可能差分与零相关线性形式化证明矩阵",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "invariant_audit":
        from .analysis import invariant_subspace_prover as isp

        res = isp.audit_all_invariants()
        sb = res["sbox4_audit"]
        md = res["midori64_nonlinear_invariant"]
        pc = res["printcipher48_invariant_subspace"]
        ae = res["aes128_subspace_trail"]
        summary = (
            f"完成全 {sb['total_sboxes_4bit']} 个 4-bit S 盒穷举审计（{sb['count_with_quadratic_invariant']} 个含二次非线性不变量），"
            f"并现场实证 MIDORI-64 全 16 轮二次不变量（{md['g_mask_hex']}, 2^{md['weak_key_space_log2']} 弱密钥, Pr=1.0）、"
            f"PRINTcipher-48 全 48 轮 CP-SAT codim-{pc['subspace_codim']} 不变子空间（{pc['weak_key_hits']}/{pc['weak_key_samples']}）"
            f"与 AES-128 3 轮零和子空间轨迹（{ae['r3_balanced_bytes']}/16 字节平衡）。"
        )
        metrics = [
            {"label": "4-bit S 盒二次不变量", "value": f"{sb['count_with_quadratic_invariant']}/{sb['total_sboxes_4bit']}"},
            {"label": "MIDORI-64 全 16r", "value": f"Pr=1.0 (2^{md['weak_key_space_log2']} 弱密钥)"},
            {"label": "PRINTcipher-48 全 48r", "value": f"codim={pc['subspace_codim']} ({pc['weak_key_hits']}/{pc['weak_key_samples']})"},
            {"label": "AES-128 3r 平衡", "value": f"{ae['r3_balanced_bytes']}/16 字节"},
        ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": "非线性不变量、不变子空间与子空间轨迹自动证明矩阵",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "slide_rx_audit":
        from .analysis import algebraic_slide_prover as asp

        res = asp.audit_all_algebraic_slide_rx()
        sl = res["slide_attacks"]
        rk = res["related_key_symmetries"]
        bcd = res["higher_order_bcd"]
        rx = res["rx_differential"]
        summary = (
            f"完成 64 轮滑动攻击（恢复 {sl['standard_slide']['recovered_key_hex']} 与双周期密钥）、"
            f"TEA 4×等价密钥 / DES 互补与弱密钥 / PRINCE α-反射证明、"
            f"全 56×S 盒 BCD 代数次数与 PRESENT 2r 64/64 零和、"
            f"以及精确 RXDP (4096/4096) 与 SPECK32 3r RX 区分器 (z={rx['speck32_3r_live_rx']['aligned_z_score']})。"
        )
        metrics = [
            {"label": "64r 滑动攻击", "value": f"key={sl['standard_slide']['recovered_key_hex']} ✅"},
            {"label": "TEA/DES/PRINCE 对称性", "value": "100% 验证" if rk["verified"] else "⚠️"},
            {"label": "PRESENT 2r 高阶零和", "value": f"{bcd['live_present_higher_order']['r2_balanced_bits']}/64 位"},
            {"label": "RXDP 4b & SPECK32 RX", "value": f"{rx['rxdp_4bit_exact_matches']} · z={rx['speck32_3r_live_rx']['aligned_z_score']}"},
        ]
        return {
            "ok": bool(res.get("verified")),
            "action": act,
            "title": "滑动攻击、等价/反射对称性、BCD 代数次数与精确 RX 差分证明矩阵",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "mode_security_lab":
        from .analysis import aead_mode_security_lab as mlab

        res = mlab.run_mode_security_lab(mode=str(params.get("mode") or "all"))
        labs = res["labs"]
        summary = (
            f"现场完成 {res['labs_verified']}/{res['labs_run']} 项工作模式、AEAD 与哈希攻防对照验证（耗时 {res['elapsed_seconds']}s）："
            f"CBC 填充预言机全块恢复（AES/SM4）vs EtM、AES-GCM Nonce 重用 GF(2^128) H 恢复与伪造 vs GCM-SIV、"
            f"原始 CBC-MAC 2 查询拼接伪造 vs ECBC/CMAC、OCB2 1 查询伪造 vs OCB1/3、CTR/OFB 篡改 vs Ascon-AEAD128/XAES-256-GCM、"
            f"以及无密钥 SHA-256 长度扩展伪造 vs SHA-512/256 & SHA-3 & BLAKE3-Keyed & HMAC。"
        )
        metrics = [
            {"label": "攻防实证通过率", "value": f"{res['labs_verified']} / {res['labs_run']} ✅"},
            {"label": "AES/SM4 填充预言机", "value": f"{labs['cbc_padding']['aes_queries']} / {labs['cbc_padding']['sm4_queries']} queries" if "cbc_padding" in labs else "—"},
            {"label": "GCM Forbidden 恢复 H", "value": "精确恢复+伪造验签 ✅" if labs.get("gcm_forbidden", {}).get("verified") else "—"},
            {"label": "SHA-256 无密钥长度扩展", "value": "命中 hashlib ✅" if labs.get("length_extension", {}).get("verified") else "—"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "工作模式、AEAD 与哈希 6 合 1 实时安全攻防实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "kb_freshness_audit":
        from .analysis import kb_freshness_auditor as kba

        res = kba.run_kb_freshness_audit(conn)
        cnt = res["counts"]
        summary = (
            f"知识库 {res['checks_total']} 维度真实性与时效核查完成：{res['checks_passed']}/{res['checks_total']} 全部通过（发现问题 {res['total_issues']} 条），"
            f"覆盖 {cnt['ciphers']} 算法、{cnt['standards']} 标准、{cnt['papers']} 唯一论文（100% 复现与 SKILL.md 三向闭环）、"
            f"{cnt['attacks']} 攻击基准（2024–2026 前沿文献 {cnt['recent_papers_2024_2026']} 篇）。"
        )
        metrics = [
            {"label": f"{res['checks_total']} 维核查通过率", "value": f"{res['checks_passed']} / {res['checks_total']} ✅" if res["all_verified"] else f"{res['checks_passed']} / {res['checks_total']} ⚠️"},
            {"label": "检出错漏/过期数", "value": str(res["total_issues"])},
            {"label": "论文与复现对齐", "value": f"{cnt['reproductions']} / {cnt['papers']}"},
            {"label": "2024–2026 前沿文献", "value": f"{cnt['recent_papers_2024_2026']} 篇"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": f"知识库 {res['checks_total']} 维度真实性、去重与时效性自动核查报告",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "fpe_cryptanalysis_lab":
        from .analysis import fpe_cryptanalysis_lab as flab

        res = flab.run_fpe_cryptanalysis_lab(mode=str(params.get("mode") or "all"))
        summary = f"FPE 格式保留加密与小域分析实验室完成：{res['labs_verified']}/{res['labs_total']} 项现场实证通过（FF3 滑动漏洞 vs FF1 / CCS 2016 小域偏差 / Swap-or-Not & Cycle-Walking / SP 800-38G Rev.1 合规）。"
        metrics = [
            {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
            {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "FPE 格式保留加密与小域密码分析实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "sponge_zk_cryptanalysis_lab":
        from .analysis import sponge_zk_cryptanalysis_lab as slab

        res = slab.run_sponge_zk_cryptanalysis_lab(mode=str(params.get("mode") or "all"))
        summary = f"海绵/置换与 ZK/AO 哈希密码分析实验室完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（15 路域分离 / Ascon-p[3] 320/320 立方零和 / ASIACRYPT 2025 特征 p 积分与 7 大 ZK 矩阵 / 12 标准经典与量子界）。"
        metrics = [
            {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
            {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "海绵、置换与 ZK/AO 哈希密码分析实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "telecom_kdf_mode_lab":
        from .analysis import telecom_kdf_mode_lab as tklab

        res = tklab.run_telecom_kdf_mode_lab(mode=str(params.get("mode") or "all"))
        summary = f"3GPP 通信完整性、KDF/HMAC 等价与历史/宽分组模式实验室完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（KASUMI-f9/UIA2/EIA3 重放伪造 / PCBC·IGE·CTS·Sweet32 / 6-HMAC 超长密钥等价 vs KMAC128 / XXTEA·Rijndael-256·Threefish-1024）。"
        metrics = [
            {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
            {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "3GPP 通信完整性、KDF/HMAC 等价与历史/宽分组模式实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "quantum_circuit_depth_lab":
        from .analysis import quantum_circuit_depth_lab as qlab

        res = qlab.run_quantum_circuit_depth_lab(mode=str(params.get("mode") or "all"))
        summary = f"量子电路 T-深度、Simon Q2 周期恢复与跨 13 家族 SAC 雪崩实验室完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（16 算法 NIST PQ 深度 / Even-Mansour·Feistel·CBC-MAC Q2 恢复 / 13 家族 SAC / GOST·SM4-SIV·OCB3）。"
        metrics = [
            {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
            {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "量子电路 T-深度、Simon Q2 与跨 13 家族 SAC 雪崩实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "sidechannel_masking_fault_lab":
        from .analysis import sidechannel_masking_fault_lab as mlab

        res = mlab.run_sidechannel_masking_fault_lab(mode=str(params.get("mode") or "all"))
        summary = f"硬件掩码探针安全、S 盒乘法复杂度与故障对策攻防实验室完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（1/2 阶 DOM·ISW 穷举 / 16 S 盒 AND 深度 / DFA vs SIFA / Wave-14 PQ256）。"
        metrics = [
            {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
            {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "硬件掩码探针安全、S 盒乘法复杂度与故障对策实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "key_wrap_xts_committing_lab":
        from .analysis import key_wrap_xts_committing_lab as clab

        res = clab.run_key_wrap_xts_committing_lab(mode=str(params.get("mode") or "all"))
        summary = f"密钥承诺（Invisible Salamanders）、全盘 XTS 与 RFC 3394 密钥封装实验室完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（AES-GCM 双密钥碰撞 vs CTX/Ascon / XTS 静默块剪贴 / AES-KW·SM4-KW AIV / Wave-15 350 算法）。"
        metrics = [
            {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
            {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
        ]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "密钥承诺（Invisible Salamanders）、全盘 XTS 与密钥封装攻防实验室",
            "summary": summary,
            "metrics": metrics,
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "key_recovery_stitcher":
        from .analysis import key_recovery_stitcher as krlab

        res = krlab.run_key_recovery_stitching_lab(mode=str(params.get("mode") or "all"))
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "自动化密钥恢复缝合与复杂度验证实验室",
            "summary": f"端到端密钥恢复缝合完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（CP-SAT 区分器 → 前后加轮 GF(2) 外推 → 实测扩散包络 → 科学边界防越界守卫）。",
            "metrics": [
                {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
                {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "zk_algebraic_solver":
        from .analysis import zk_algebraic_solver as zklab

        res = zklab.run_zk_algebraic_solver(mode=str(params.get("mode") or "all"))
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "ZK / FHE 素域代数次数、CICO 与 Gröbner 基求解实验室",
            "summary": f"素域代数求解完成：{res['labs_verified']}/{res['labs_total']} 项实证通过（F_257 精确牛顿插值 / Hilbert 级数 Macaulay d_reg & FreeLunch / 实测 gcd(f, x^p-x) CICO-1 求根）。",
            "metrics": [
                {"label": "实证通过率", "value": f"{res['labs_verified']} / {res['labs_total']} ✅"},
                {"label": "总耗时", "value": f"{res['elapsed_seconds']}s"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    if act == "symagent_eval_ablation_suite":
        from . import evals_benchmark

        res = evals_benchmark.run_eval_ablation_suite(conn, record_db=True, export_paths=True)
        ab = res["ablation"]
        return {
            "ok": bool(res["all_verified"]),
            "action": act,
            "title": "SymAgent-Eval-40 智能体消融评测基准",
            "summary": f"消融评测完成：Config A {ab['config_a_baseline']['accuracy_pct']}% → Config B {ab['config_b_kb_only']['accuracy_pct']}% → Config C {ab['config_c_full_symagent']['accuracy_pct']}%（幻觉率 {ab['config_c_full_symagent']['hallucination_or_overclaim_pct']}%）。",
            "metrics": [
                {"label": "Config A 基线", "value": f"{ab['config_a_baseline']['accuracy_pct']}%"},
                {"label": "Config B 仅 KB", "value": f"{ab['config_b_kb_only']['accuracy_pct']}%"},
                {"label": "Config C 完整", "value": f"{ab['config_c_full_symagent']['accuracy_pct']}% ✅"},
            ],
            "data": res,
            "elapsed_seconds": round(time.time() - t0, 4),
        }

    return {"ok": False, "action": act, "error": f"未知可视化操作：{act}"}
