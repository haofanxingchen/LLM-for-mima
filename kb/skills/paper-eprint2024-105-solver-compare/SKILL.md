---
name: paper-eprint2024-105-solver-compare
description: "Paper reproduction playbook for Emanuele Bellini, Alessandro De Piccoli, Mattia Formenti, David Gerault, Paul Huynh, Simone Pelizzola, Sergio Polese, Andrea Visconti (2024, eprint-2024-105) - Differential cryptanalysis with SAT, SMT, MILP, and CP: a detailed comparison for bit-oriented primitives."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, SAT, SMT, CP-SAT, MILP, solver-comparison, PRESENT, eprint-2024-105]
---

- **严格边界**：在 3 轮 PRESENT 差分最优权重（8.0）上交叉核验 CP-SAT 与 Z3 SMT 两类后端精确一致性；不含 20 算法全基准耗时对照。

# 论文复现指南：SAT/SMT/MILP/CP 差分求解器交叉对比（ePrint 2024/105）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini, Alessandro De Piccoli, Mattia Formenti, David Gerault, Paul Huynh, Simone Pelizzola, Sergio Polese, Andrea Visconti, *"Differential cryptanalysis with SAT, SMT, MILP, and CP: a detailed comparison for bit-oriented primitives"*（ePrint 2024/105 / CANS 2023，2024，库内 slug `eprint-2024-105`，链接 `https://eprint.iacr.org/2024/105`）。
- **复现边界**：3-round PRESENT-80 exact cross-solver agreement across PySAT, OR-Tools CP-SAT, and Z3 SMT (all -8.0)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 系统对比 SAT、SMT、MILP 与 CP 等不同约束范式在对称密码差分特征搜索上的建模紧凑度、求解速度与内存表现。
2. 多求解器交叉验证（cross-solver verification）不仅用于性能基准，更是防范单一模型编码 bug 的黄金标准。

## 3. 平台复现思路与实测结果
- **复现思路**：在 3 轮 PRESENT-80 上并行运行 PySAT（`present_diff`）、OR-Tools CP-SAT（`present_cpsat`）与 Z3 SMT（`present_smt`）三套独立后端，三者全部精确收敛到最优概率 **`2^-8.0`** 且独立复核全部通过。
- **实测验证结果**（`symagent repro-paper eprint-2024-105`）：
  - `sat_prob_log2`: `-8.0`
  - `cpsat_prob_log2`: `-8.0`
  - `smt_prob_log2`: `-8.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 不同求解器找到的具体路径可能不唯一（存在多条同最优权重特征），交叉验证应比对**最优目标值**并对每条输出路径分别做独立复核。
- SAT/CP 在小规模轻量 S 盒上往往比纯 SMT 位向量更快，而 SMT 在复杂 ARX 位运算建模上表达更直观。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2024-105
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/present_diff.py`、`src/symagent/analysis/present_cpsat.py`、`src/symagent/analysis/present_smt.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch11.py::_repro_427_bellini2024_solver_compare`｜命令：`symagent repro-paper eprint-2024-105`
- **严格边界**：在 3 轮 PRESENT 差分最优权重（8.0）上交叉核验 CP-SAT 与 Z3 SMT 两类后端精确一致性；不含 20 算法全基准耗时对照。
- **实测耗时**：`4.328s`
- **实测指标**：
  - `cpsat_3r_weight`: `8.0`
  - `smt_3r_weight`: `8.0`
  - `solvers_agree_exact`: `True`
  - `verified`: `True`
