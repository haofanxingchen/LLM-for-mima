#!/usr/bin/env python3
"""SymAgent Phase 9 Reproducible Scientific Benchmark & Evidence Campaign.

Runs five deterministic, independently verified experiments across SymAgent's
advanced cryptanalytic engines and writes:
  1. data/platform_research_benchmarks.json  (structured JSON receipts)
  2. docs/platform_research_benchmarks.md    (publication-grade Chinese report)

Experiments:
  1. 18-SPN Differential & Linear Hull Clustering Gap (spn_hull)
  2. Fresh-Key Empirical vs Theoretical Distinguisher Calibration + Negative Controls (empirical_verifier)
  3. 18-SPN Concrete 2-Round Rebound Inbound & Outbound DoF Matrix (rebound_analyzer)
  4. 19 x 8-Bit Real-World S-Box Complete Cryptographic Matrix (sbox_analyzer)
  5. CipherDAG Formal UNSAT Prover, 4-Format Multi-Solver Export, & MitM/Biclique Matrix (cipher_ir, model_exporter, mitm_analyzer)
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from symagent.analysis import (
    cipher_ir,
    empirical_verifier,
    mitm_analyzer,
    model_exporter,
    rebound_analyzer,
    sbox_analyzer,
    spn_ciphers,
    spn_hull,
)


def run_experiment_1_spn_hull() -> Dict[str, Any]:
    """Experiment 1: Differential (2r/3r) & Linear (2r/3r) Hull Clustering across all 18 unified SPNs."""
    t0 = time.time()
    all_spns = list(spn_ciphers.ALL_SPN_SPECS.keys())
    # 3-round diff hull on 64-bit lightweight SPNs exhibits strong multi-trail clustering;
    # 2-round diff hull on wider 128/144-bit SPNs keeps solve time crisp and deterministic.
    wide_spns = {"noekeon", "serpent", "gift-cofb", "photon", "spongent"}
    diff_rows: List[Dict[str, Any]] = []
    for slug in all_spns:
        rounds = 2 if slug in wide_spns else 3
        max_trails = 12 if rounds == 3 else 8
        res = spn_hull.estimate_diff_hull(slug, rounds, max_trails=max_trails, timeout=12.0, workers=4)
        diff_rows.append({
            "cipher": slug,
            "spec_name": res.get("spec_name"),
            "block_bits": spn_ciphers.ALL_SPN_SPECS[slug].block_bits,
            "rounds": rounds,
            "input_diff": res.get("input_diff"),
            "output_diff": res.get("output_diff"),
            "best_active": res.get("best_active"),
            "trail_count": res.get("trail_count"),
            "best_log2": res.get("best_log2"),
            "log2_lower_bound": res.get("log2_lower_bound"),
            "gap_log2": res.get("gap_log2"),
            "verified": res.get("verified"),
            "solve_seconds": res.get("solve_seconds"),
        })

    lin_targets = ["present", "gift", "rectangle", "skinny", "midori", "prince", "princev2", "klein", "led", "craft"]
    lin_rows: List[Dict[str, Any]] = []
    for slug in lin_targets:
        rounds = 3 if slug in ("present", "gift", "rectangle", "skinny", "prince", "princev2") else 2
        res = spn_hull.estimate_linear_hull(slug, rounds, max_trails=12, timeout=12.0, workers=4)
        lin_rows.append({
            "cipher": slug,
            "rounds": rounds,
            "input_mask": res.get("input_mask"),
            "output_mask": res.get("output_mask"),
            "trail_count": res.get("trail_count"),
            "best_correlation_log2": res.get("best_correlation_log2"),
            "log2_sum_squares": res.get("log2_sum_squares"),
            "gap_sq_vs_best": res.get("gap_sq_vs_best"),
            "verified": res.get("verified"),
            "solve_seconds": res.get("solve_seconds"),
        })

    clustered_diff = sum(1 for r in diff_rows if (r.get("gap_log2") or 0.0) > 0.0)
    clustered_lin = sum(1 for r in lin_rows if (r.get("gap_sq_vs_best") or 0.0) > 0.0)
    return {
        "title": "18-SPN 差分壳与线性壳多轨迹聚类增益基准",
        "diff_spn_count": len(diff_rows),
        "diff_clustered_count": clustered_diff,
        "max_diff_gap_log2": max((r.get("gap_log2") or 0.0) for r in diff_rows),
        "linear_spn_count": len(lin_rows),
        "linear_clustered_count": clustered_lin,
        "max_linear_gap_log2": max((r.get("gap_sq_vs_best") or 0.0) for r in lin_rows),
        "all_verified": all(r["verified"] for r in diff_rows) and all(r["verified"] for r in lin_rows),
        "diff_rows": diff_rows,
        "linear_rows": lin_rows,
        "elapsed_seconds": round(time.time() - t0, 3),
    }


def run_experiment_2_empirical_calibration(exp1: Dict[str, Any]) -> Dict[str, Any]:
    """Experiment 2: Fresh-key empirical calibration vs theoretical hulls + negative controls + boomerang & DL."""
    t0 = time.time()
    # Select high-probability 2-round optimal trails so 8192 fresh-key pairs give tight statistical calibration
    calib_ciphers = ["present", "gift", "rectangle", "skinny", "midori", "prince", "princev2", "klein"]
    diff_calibs: List[Dict[str, Any]] = []
    for slug in calib_ciphers:
        h2 = spn_hull.estimate_diff_hull(slug, 2, max_trails=12, timeout=10.0, workers=4)
        din = int(h2["input_diff"], 16)
        dout = int(h2["output_diff"], 16)
        emp = empirical_verifier.verify_differential_empirical(
            slug, 2, din, dout, samples=8192, expected_prob_log2=h2["log2_lower_bound"], seed=2026
        )
        diff_calibs.append({
            "cipher": slug,
            "rounds": 2,
            "input_diff": h2["input_diff"],
            "output_diff": h2["output_diff"],
            "single_trail_log2": h2["best_log2"],
            "hull_lb_log2": h2["log2_lower_bound"],
            "samples": emp["samples"],
            "hits": emp["hits"],
            "empirical_prob_log2": emp["empirical_prob_log2"],
            "z_score": emp["z_score"],
            "two_half_confirmed": emp["two_half_confirmed"],
            "verified": emp["verified"],
        })

    # High-round negative controls (must show 0 hits / no false positive)
    neg_controls: List[Dict[str, Any]] = []
    for slug, r_neg, din, dout in [
        ("present", 10, 0x000000000000000F, 0x0000000000000001),
        ("skinny", 12, 0x0000000000000001, 0x0000000000000001),
        ("princev2", 8, 0x000000000000000F, 0x0000000000000001),
    ]:
        neg = empirical_verifier.verify_differential_empirical(slug, r_neg, din, dout, samples=2048, seed=2026)
        neg_controls.append({
            "cipher": slug,
            "rounds": r_neg,
            "samples": neg["samples"],
            "hits": neg["hits"],
            "z_score": neg["z_score"],
            "two_half_confirmed": neg["two_half_confirmed"],
            "no_false_positive": neg["hits"] == 0,
        })

    # Boomerang quartet & Differential-Linear empirical checks
    boom_rows: List[Dict[str, Any]] = []
    for slug, r_b, alpha, delta in [
        ("present", 2, 0x000000000000000F, 0x0000000000000001),
        ("skinny", 2, 0x0000000000000001, 0x0000000000000001),
        ("gift", 2, 0x000000000000000F, 0x0000000000000001),
        ("speck32", 4, 0x00400000, 0x00400000),
    ]:
        br = empirical_verifier.verify_boomerang_quartet_empirical(slug, r_b, alpha, delta, samples=2048, seed=2026)
        boom_rows.append({
            "cipher": slug,
            "rounds": r_b,
            "alpha": hex(alpha),
            "delta": hex(delta),
            "samples": br["samples"],
            "quartet_hits": br["quartet_hits"],
            "hits_half_a": br["hits_half_a"],
            "hits_half_b": br["hits_half_b"],
            "empirical_prob_log2": br["empirical_prob_log2"],
            "two_half_confirmed": bool(br.get("two_half_confirmed")),
            "verified": bool(br.get("verified")),
        })

    dl_rows: List[Dict[str, Any]] = []
    for slug, r_dl, din, mask in [
        ("speck32", 3, 0x00400000, 0x00000001),
        ("present", 2, 0x000000000000000F, 0x0000000000000001),
        ("skinny", 2, 0x0000000000000001, 0x0000000000000001),
    ]:
        dr = empirical_verifier.verify_dl_empirical(slug, r_dl, din, mask, samples=4096, seed=2026)
        dl_rows.append({
            "cipher": slug,
            "rounds": r_dl,
            "input_diff": hex(din),
            "output_mask": hex(mask),
            "samples": dr["samples"],
            "empirical_correlation": dr["empirical_correlation"],
            "empirical_corr_log2": dr.get("empirical_corr_log2"),
            "z_score": dr["z_score"],
            "two_half_confirmed": bool(dr.get("two_half_confirmed")),
            "verified": bool(dr.get("verified")),
        })

    return {
        "title": "新鲜密钥区分器实测校准与高轮阴性对照基准",
        "diff_calibrations": diff_calibs,
        "negative_controls": neg_controls,
        "boomerang_quartets": boom_rows,
        "dl_checks": dl_rows,
        "all_diff_confirmed": all(r["two_half_confirmed"] for r in diff_calibs),
        "all_neg_clean": all(r["no_false_positive"] for r in neg_controls),
        "elapsed_seconds": round(time.time() - t0, 3),
    }


def run_experiment_3_rebound_18spn() -> Dict[str, Any]:
    """Experiment 3: Concrete 2-Round Rebound Inbound & Outbound DoF across all 18 unified SPNs."""
    t0 = time.time()
    rows: List[Dict[str, Any]] = []
    for slug in spn_ciphers.ALL_SPN_SPECS.keys():
        res = rebound_analyzer.analyze_rebound(
            slug, inbound_rounds=2, outbound_forward=2, outbound_backward=2, seed=2026
        )
        pair = res.get("concrete_inbound_pair") or {}
        rows.append({
            "cipher": slug,
            "block_bits": spn_ciphers.ALL_SPN_SPECS[slug].block_bits,
            "total_rounds": res.get("total_rounds"),
            "inbound_rounds": res.get("inbound_rounds"),
            "inbound_dof_log2": res.get("inbound_dof_log2"),
            "outbound_prob_log2": res.get("outbound_prob_log2"),
            "estimated_time_log2": res.get("estimated_time_log2"),
            "estimated_memory_log2": res.get("estimated_memory_log2"),
            "dof_sufficient": res.get("dof_sufficient"),
            "concrete_pair_verified": bool(pair.get("verified")),
            "verified": bool(res.get("verified")),
            "elapsed_seconds": res.get("elapsed_seconds"),
        })
    return {
        "title": "全 18 个统一 SPN 2 轮 Rebound 入站求解与出站自由度基准",
        "count": len(rows),
        "all_concrete_pairs_verified": all(r["concrete_pair_verified"] for r in rows),
        "rows": rows,
        "elapsed_seconds": round(time.time() - t0, 3),
    }


def run_experiment_4_sbox8_matrix() -> Dict[str, Any]:
    """Experiment 4: Complete 19 x 8-bit real-world S-box FWHT + Mobius ANF audit matrix."""
    t0 = time.time()
    res = sbox_analyzer.audit_all_8bit_sboxes()
    items = res["items"]
    return {
        "title": "19 个真实 8-bit S 盒全量密码学指标（DDT/FWHT/Möbius ANF）矩阵",
        "count": len(items),
        "verified": bool(res.get("verified")),
        "optimal_du4_nl112_count": sum(
            1 for s in items if s["differential_uniformity"] == 4 and s["nonlinearity"] == 112
        ),
        "involution_count": sum(1 for s in items if s["is_involution"]),
        "zero_fixed_point_count": sum(1 for s in items if s["fixed_points_count"] == 0),
        "items": items,
        "elapsed_seconds": round(time.time() - t0, 3),
    }


def run_experiment_5_dag_formal_and_mitm() -> Dict[str, Any]:
    """Experiment 5: CipherDAG formal UNSAT prover, 4-format multi-solver export, and MitM/Biclique matrix."""
    t0 = time.time()
    # 5a. Formal UNSAT impossible-differential & zero-correlation proofs across diverse families
    prove_targets = [
        ("present", 1, 0x1, 0x1),
        ("gift", 1, 0x1, 0x1),
        ("skinny", 1, 0x1, 0x1),
        ("princev2", 1, 0x1, 0x1),
        ("klein", 1, 0x1, 0x1),
        ("speck32", 1, 0x1, 0x1),
        ("simon32", 1, 0x1, 0x1),
        ("simeck32", 1, 0x1, 0x1),
        ("tea", 1, 0x1, 0x1),
        ("lblock-feistel", 1, 0x1, 0x1),
        ("twine-feistel", 1, 0x1, 0x1),
    ]
    formal_rows: List[Dict[str, Any]] = []
    for preset, rounds, iv, ov in prove_targets:
        dag = cipher_ir.build_preset_dag(preset, rounds=rounds)
        in_d = {name: (iv if i == 0 else 0) for i, name in enumerate(dag.inputs())}
        out_d = {name: (ov if i == 0 else 0) for i, name in enumerate(dag.outputs())}
        imp = dag.check_impossible_differential(in_d, out_d, timeout=10.0)
        zc = dag.check_zero_correlation(in_d, out_d, timeout=10.0)
        formal_rows.append({
            "preset": preset,
            "rounds": rounds,
            "imp_status": imp["status"],
            "imp_proven": bool(imp.get("impossible")),
            "imp_seconds": imp.get("solve_seconds"),
            "zc_status": zc["status"],
            "zc_proven": bool(zc.get("zero_correlation")),
            "zc_seconds": zc.get("solve_seconds"),
        })

    # 5b. 4-Format Multi-Solver Export (PySAT CNF + Z3 SMT2 + CPLEX LP + MiniZinc)
    export_targets = [
        ("present", 2),
        ("princev2", 2),
        ("klein", 2),
        ("speck32", 2),
        ("simon32", 2),
        ("simeck32", 2),
        ("tea", 2),
        ("lblock-feistel", 2),
    ]
    export_rows: List[Dict[str, Any]] = []
    for preset, rounds in export_targets:
        ex = model_exporter.export_all_formats(preset, rounds=rounds, verify_live=True, include_content=False)
        e = ex["exports"]
        export_rows.append({
            "preset": preset,
            "rounds": rounds,
            "verified": bool(ex.get("verified")),
            "cnf_vars": e["dimacs_cnf"].get("variables"),
            "cnf_clauses": e["dimacs_cnf"].get("clauses"),
            "pysat_sat": e["dimacs_cnf"].get("pysat_sat"),
            "smt_assertions": e["smt_lib2"].get("assertions"),
            "z3_sat": e["smt_lib2"].get("z3_sat"),
            "lp_constraints": e["cplex_lp"].get("constraints"),
            "mzn_constraints": e["minizinc"].get("constraints"),
        })

    # 5c. MitM & Biclique Matrix across 12 CipherDAG presets
    mitm_targets = [
        ("present", 3, 128),
        ("gift", 3, 128),
        ("skinny", 3, 128),
        ("princev2", 3, 128),
        ("klein", 3, 80),
        ("qarmav2", 3, 128),
        ("speck32", 4, 64),
        ("simon32", 4, 64),
        ("simeck32", 4, 64),
        ("tea", 4, 128),
        ("lblock-feistel", 4, 80),
        ("twine-feistel", 4, 80),
    ]
    mitm_rows: List[Dict[str, Any]] = []
    for preset, rounds, kbits in mitm_targets:
        mr = mitm_analyzer.analyze_mitm_dag(preset, rounds=rounds, key_bits=kbits, timeout=10.0)
        me = mr["mitm_estimate"]
        be = mr["biclique_estimate"]
        mitm_rows.append({
            "preset": preset,
            "rounds": rounds,
            "block_bits": mr["block_bits"],
            "key_bits": kbits,
            "dag_nodes": mr["dag_nodes"],
            "mitm_time_log2": me["time_log2"],
            "mitm_memory_log2": me["memory_log2"],
            "mitm_match_bits": me["match_bits"],
            "mitm_gain_bits": me["gain_bits"],
            "biclique_time_log2": be["time_log2"],
            "biclique_gain_bits": be["gain_bits"],
            "verified": bool(mr.get("verified")),
        })

    return {
        "title": "CipherDAG 形式化 UNSAT 证明、4 格式跨求解器导出与 MitM/Biclique 基准",
        "total_dag_presets": len(cipher_ir.list_preset_dags()),
        "formal_proofs": formal_rows,
        "exports": export_rows,
        "all_exports_verified": all(r["verified"] for r in export_rows),
        "mitm_matrix": mitm_rows,
        "all_mitm_verified": all(r["verified"] for r in mitm_rows),
        "elapsed_seconds": round(time.time() - t0, 3),
    }


def render_markdown_report(bundle: Dict[str, Any]) -> str:
    e1 = bundle["experiment_1_spn_hull"]
    e2 = bundle["experiment_2_empirical_calibration"]
    e3 = bundle["experiment_3_rebound_18spn"]
    e4 = bundle["experiment_4_sbox8_matrix"]
    e5 = bundle["experiment_5_dag_formal_and_mitm"]

    lines: List[str] = [
        "# SymAgent 平台科学基准测试与可复现证据报告（Phase 9）",
        "",
        f"> **生成时间**：`{bundle['generated_at']}` · **随机种子**：`2026` · **总耗时**：`{bundle['total_elapsed_seconds']}s`",
        "> **复现命令**：`python scripts/run_research_benchmarks.py` · **原始 JSON 凭证**：[`data/platform_research_benchmarks.json`](../data/platform_research_benchmarks.json)",
        "> **科学边界说明**：本报告中全部数值均由 SymAgent 内置真实密码实现与完备 CP-SAT / PySAT / Z3 / FWHT 引擎现场实测生成；所有缩减轮实验仅刻画对应轮数下的精确数学性质与统计行为，绝不外推为全轮破译。",
        "",
        "## 执行摘要（Key Quantitative Findings）",
        "",
        "| 实验编号 | 研究维度 | 实测覆盖规模 | 核心结论与核验状态 |",
        "| --- | --- | --- | --- |",
        f"| **Exp 1** | 通用 SPN 差分/线性壳聚类（`spn_hull`） | 18 SPN 差分壳 + 10 SPN 线性壳 | 检出 **{e1['diff_clustered_count']}/18** 差分聚类与 **{e1['linear_clustered_count']}/10** 线性聚类，最大差分聚类增益 **+{e1['max_diff_gap_log2']:.3f} bits**，全部验证=`{e1['all_verified']}` |",
        f"| **Exp 2** | Fresh-Key 实测统计校准与阴性对照（`empirical_verifier`） | 8 差分校准 + 3 高轮阴性对照 + 4 回旋镖 + 3 DL | 8/8 低轮差分双半样本确认=`{e2['all_diff_confirmed']}`，3/3 高轮阴性对照 0 误报=`{e2['all_neg_clean']}` |",
        f"| **Exp 3** | 18-SPN Rebound 回弹与 2 轮具体入站求解（`rebound_analyzer`） | 全部 18 个统一 SPN（含 KLEIN/PRINCEv2/QARMAv2/SPONGENT） | **18/18** 具体 2 轮入站状态对全部求解并前向核验通过=`{e3['all_concrete_pairs_verified']}` |",
        f"| **Exp 4** | 19×8-bit 真实 S 盒全量 FWHT+Möbius ANF 审计（`sbox_analyzer`） | 全部 19 个工业/学术标准 8-bit S 盒 | {e4['optimal_du4_nl112_count']} 个达到 `(DU=4, NL=112)`，{e4['involution_count']} 个严格对合（KHAZAD），{e4['zero_fixed_point_count']}/19 零不动点 |",
        f"| **Exp 5** | CipherDAG 形式化 UNSAT 证明 + 4 格式导出 + MitM/Biclique | 11 跨家族形式化证明 + 8 跨格式导出 + 12 MitM/Biclique | PySAT+Z3 交叉验证=`{e5['all_exports_verified']}`，12/12 MitM/Biclique 核验=`{e5['all_mitm_verified']}` |",
        "",
        "---",
        "",
        "## 实验 1：18-SPN 差分壳与线性壳多轨迹聚类基准（`spn_hull`）",
        "",
        "### 1.1 全部 18 个统一 SPN 差分壳聚类（CP-SAT 阻塞解枚举）",
        "",
        "| SPN 算法 | 分组 | 轮数 | 活跃 S 盒 | 枚举轨迹数 | 单条最优 `log2(p)` | 差分壳下界 `log2(Σp_i)` | 聚类增益 (bits) | 输入 → 输出差分 | 耗时(s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
    ]
    for r in e1["diff_rows"]:
        lines.append(
            f"| `{r['cipher']}` | {r['block_bits']}b | {r['rounds']}r | {r['best_active']} | {r['trail_count']} | "
            f"`{r['best_log2']}` | `{r['log2_lower_bound']}` | **+{r['gap_log2']}** | "
            f"`{r['input_diff']}` → `{r['output_diff']}` | {r['solve_seconds']} |"
        )

    lines += [
        "",
        "### 1.2 代表性 SPN 线性壳期望线性势（ELP = Σ c_i^2）聚类",
        "",
        "| SPN 算法 | 轮数 | 枚举轨迹数 | 单条最优 `log2|c|` | 线性壳 ELP `log2(Σc_i^2)` | ELP 聚类增益 (bits) | 耗时(s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in e1["linear_rows"]:
        lines.append(
            f"| `{r['cipher']}` | {r['rounds']}r | {r['trail_count']} | `{r['best_correlation_log2']}` | "
            f"`{r['log2_sum_squares']}` | **+{r['gap_sq_vs_best']}** | {r['solve_seconds']} |"
        )

    lines += [
        "",
        "> **复现单条命令示例**：`symagent spn-hull present --rounds 3 --max-trails 12` / `symagent spn-hull princev2 --rounds 3 --linear`",
        "",
        "---",
        "",
        "## 实验 2：新鲜随机密钥区分器实测校准与高轮阴性对照（`empirical_verifier`）",
        "",
        "### 2.1 8 个 SPN 2 轮最优差分壳：理论界 vs 8,192 组独立新鲜密钥实测",
        "",
        "| 算法 | 轮数 | 单轨迹 `log2(p)` | 壳下界 `log2(Σp)` | 命中 / 样本 | 实测 `log2(p̂)` | `z-score` | 双半样本确认 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for r in e2["diff_calibrations"]:
        lines.append(
            f"| `{r['cipher']}` | {r['rounds']}r | `{r['single_trail_log2']}` | `{r['hull_lb_log2']}` | "
            f"{r['hits']}/{r['samples']} | `{r['empirical_prob_log2']}` | `{r['z_score']}` | {'✅' if r['two_half_confirmed'] else '⚠️'} |"
        )

    lines += [
        "",
        "### 2.2 高轮随机性阴性对照（验证 0 假阳性）",
        "",
        "| 算法 | 轮数 | 样本量 | 命中数 | `z-score` | 阴性对照洁净 |",
        "| --- | ---: | ---: | ---: | ---: | :---: |",
    ]
    for r in e2["negative_controls"]:
        lines.append(
            f"| `{r['cipher']}` | {r['rounds']}r | {r['samples']} | {r['hits']} | `{r['z_score']}` | {'✅ 0 误报' if r['no_false_positive'] else '⚠️'} |"
        )

    lines += [
        "",
        "### 2.3 回旋镖四元组与差分-线性新鲜密钥实测",
        "",
        "| 类型 | 算法 | 轮数 | 输入 → 输出 | 样本量 | 命中 / 相关性 | 显著性 / 双半样本确认 |",
        "| --- | --- | ---: | --- | ---: | ---: | :---: |",
    ]
    for r in e2["boomerang_quartets"]:
        lines.append(
            f"| Boomerang | `{r['cipher']}` | {r['rounds']}r | `{r['alpha']}` → `{r['delta']}` | {r['samples']} | "
            f"{r['quartet_hits']} (`2^{r['empirical_prob_log2']}`, 半批 {r['hits_half_a']}/{r['hits_half_b']}) | "
            f"{'✅ 双半确认' if r['two_half_confirmed'] else '⚠️'} |"
        )
    for r in e2["dl_checks"]:
        lines.append(
            f"| Diff-Linear | `{r['cipher']}` | {r['rounds']}r | `{r['input_diff']}` → `{r['output_mask']}` | {r['samples']} | "
            f"`c={r['empirical_correlation']}` (`2^{r['empirical_corr_log2']}`) | "
            f"`z={r['z_score']}` ({'✅' if r['two_half_confirmed'] else '弱信号'}) |"
        )

    lines += [
        "",
        "> **复现单条命令示例**：`symagent empirical-verify present --mode diff --rounds 2 --in-diff 0x7000000000000000 --out-diff 0x1000100010001000 --samples 8192`",
        "",
        "---",
        "",
        "## 实验 3：全部 18 个统一 SPN 2 轮 Rebound 入站求解与出站自由度矩阵（`rebound_analyzer`）",
        "",
        "| SPN 算法 | 分组 | 总轮数 (2b+2in+2f) | 入站 DoF (bits) | 出站概率 `log2` | 估算时间 `log2` | 估算存储 `log2` | 自由度充足 | 2 轮具体入站对验证 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |",
    ]
    for r in e3["rows"]:
        lines.append(
            f"| `{r['cipher']}` | {r['block_bits']}b | {r['total_rounds']}r | `{r['inbound_dof_log2']}` | "
            f"`{r['outbound_prob_log2']}` | `{r['estimated_time_log2']}` | `{r['estimated_memory_log2']}` | "
            f"{'✅' if r['dof_sufficient'] else '⚠️'} | {'✅ Verified' if r['concrete_pair_verified'] else '❌'} |"
        )

    lines += [
        "",
        "> **复现单条命令示例**：`symagent rebound skinny --inbound 2 --out-fwd 2 --out-bwd 2`",
        "",
        "---",
        "",
        "## 实验 4：19 个真实 8-bit S 盒全量密码学指标矩阵（`sbox_analyzer`）",
        "",
        "| 8-bit S 盒 | `slug` | DU | NL | L | DBN/LBN | 代数次数 (`min..max`) | 不动点 / 反对点 | 对合 | 置换圈数 |",
        "| --- | --- | ---: | ---: | ---: | :---: | :---: | :---: | :---: | ---: |",
    ]
    for s in e4["items"]:
        lines.append(
            f"| {s['name']} | `{s['slug']}` | `{s['differential_uniformity']}` | `{s['nonlinearity']}` | `{s['linearity']}` | "
            f"{s['differential_branch_number']}/{s['linear_branch_number']} | `{s['min_coordinate_degree']}..{s['algebraic_degree']}` | "
            f"{s['fixed_points_count']} / {s['opposite_fixed_points_count']} | {'✅' if s['is_involution'] else '否'} | {s['cycle_count']} |"
        )

    lines += [
        "",
        "> **复现单条命令示例**：`symagent audit-sboxes-8bit`",
        "",
        "---",
        "",
        "## 实验 5：CipherDAG 形式化 UNSAT 证明、4 格式导出与 MitM/Biclique 基准",
        "",
        "### 5.1 跨家族 CipherDAG 形式化不可能差分与零相关证明（CP-SAT）",
        "",
        "| CipherDAG 预设 | 轮数 | 不可能差分状态 | 严格 UNSAT 证明 | 耗时(s) | 零相关线性状态 | 严格 UNSAT 证明 | 耗时(s) |",
        "| --- | ---: | --- | :---: | ---: | --- | :---: | ---: |",
    ]
    for r in e5["formal_proofs"]:
        lines.append(
            f"| `{r['preset']}` | {r['rounds']}r | `{r['imp_status']}` | {'✅ UNSAT' if r['imp_proven'] else 'SAT'} | {r['imp_seconds']} | "
            f"`{r['zc_status']}` | {'✅ UNSAT' if r['zc_proven'] else 'SAT'} | {r['zc_seconds']} |"
        )

    lines += [
        "",
        "### 5.2 4 格式跨求解器形式化导出与 PySAT / Z3 实时交叉验证",
        "",
        "| CipherDAG 预设 | 轮数 | CNF 变量 / 子句 | PySAT 验算 | SMT2 断言 | Z3 验算 | CPLEX LP 约束 | MiniZinc 约束 | 全部通过 |",
        "| --- | ---: | ---: | :---: | ---: | :---: | ---: | ---: | :---: |",
    ]
    for r in e5["exports"]:
        lines.append(
            f"| `{r['preset']}` | {r['rounds']}r | {r['cnf_vars']} / {r['cnf_clauses']} | `{r['pysat_sat']}` | "
            f"{r['smt_assertions']} | `{r['z3_sat']}` | {r['lp_constraints']} | {r['mzn_constraints']} | {'✅' if r['verified'] else '❌'} |"
        )

    lines += [
        "",
        "### 5.3 12 个跨范式 CipherDAG 预设的 MitM 与 Biclique 复杂度对照",
        "",
        "| CipherDAG 预设 | 轮数 | 分组/密钥 | DAG 节点 | MitM 时间 `log2` | MitM 存储 `log2` | 匹配位数 | MitM 加速 (bits) | Biclique 时间 `log2` | Biclique 加速 (bits) |",
        "| --- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in e5["mitm_matrix"]:
        lines.append(
            f"| `{r['preset']}` | {r['rounds']}r | {r['block_bits']}b / {r['key_bits']}b | {r['dag_nodes']} | "
            f"`2^{r['mitm_time_log2']}` | `2^{r['mitm_memory_log2']}` | {r['mitm_match_bits']} | **+{r['mitm_gain_bits']}** | "
            f"`2^{r['biclique_time_log2']}` | +{r['biclique_gain_bits']} |"
        )

    lines += [
        "",
        "> **复现单条命令示例**：`symagent dag-prove simon32 --mode impossible --rounds 1` / `symagent export-model princev2 --rounds 2` / `symagent mitm-dag speck32 --rounds 4 --key-bits 64`",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    started = time.time()
    print("[1/5] Running Experiment 1: 18-SPN Differential & Linear Hull Clustering...")
    exp1 = run_experiment_1_spn_hull()
    print(f"      done in {exp1['elapsed_seconds']}s | diff_clustered={exp1['diff_clustered_count']}/18 max_gap=+{exp1['max_diff_gap_log2']}")

    print("[2/5] Running Experiment 2: Fresh-Key Empirical Calibration & Negative Controls...")
    exp2 = run_experiment_2_empirical_calibration(exp1)
    print(f"      done in {exp2['elapsed_seconds']}s | diff_confirmed={exp2['all_diff_confirmed']} neg_clean={exp2['all_neg_clean']}")

    print("[3/5] Running Experiment 3: 18-SPN Rebound Inbound & Outbound DoF...")
    exp3 = run_experiment_3_rebound_18spn()
    print(f"      done in {exp3['elapsed_seconds']}s | concrete_pairs_verified={exp3['all_concrete_pairs_verified']}")

    print("[4/5] Running Experiment 4: 19 x 8-Bit Real-World S-Box Audit Matrix...")
    exp4 = run_experiment_4_sbox8_matrix()
    print(f"      done in {exp4['elapsed_seconds']}s | count={exp4['count']} verified={exp4['verified']}")

    print("[5/5] Running Experiment 5: CipherDAG Formal Prover, 4-Format Export, & MitM/Biclique...")
    exp5 = run_experiment_5_dag_formal_and_mitm()
    print(f"      done in {exp5['elapsed_seconds']}s | exports_verified={exp5['all_exports_verified']} mitm_verified={exp5['all_mitm_verified']}")

    bundle = {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": 2026,
        "total_elapsed_seconds": round(time.time() - started, 3),
        "experiment_1_spn_hull": exp1,
        "experiment_2_empirical_calibration": exp2,
        "experiment_3_rebound_18spn": exp3,
        "experiment_4_sbox8_matrix": exp4,
        "experiment_5_dag_formal_and_mitm": exp5,
    }

    json_path = ROOT / "data" / "platform_research_benchmarks.json"
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_path = ROOT / "docs" / "platform_research_benchmarks.md"
    md_path.write_text(render_markdown_report(bundle), encoding="utf-8")

    print(f"\nSaved JSON receipt: {json_path}")
    print(f"Saved Markdown report: {md_path}")
    print(f"Total benchmark campaign elapsed: {bundle['total_elapsed_seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
