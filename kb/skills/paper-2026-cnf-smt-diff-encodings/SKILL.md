---
name: paper-2026-cnf-smt-diff-encodings
description: "Paper reproduction playbook for Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers (2026, curated-2026-cnf-smt-differential-encodings): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SAT, CNF, MILP, SboxAnalyzer, DDT, PRESENT, GIFT, SKINNY, curated-2026-cnf-smt-differential-encodings]
---

# 论文复现指南：轻量分组密码 SAT 差分分析的 CNF/SMT 编码评估（2026）

## 1. 论文信息与边界声明
- **论文**：Marzieh Vahid Dastjerdi, Majid Rahimi, Iman Mirzaali Mazandarani, Sadegh Sadeghi, *"Evaluating CNF/SMT Encodings for SAT-Based Differential Cryptanalysis of Lightweight Block Ciphers"*（ISCISC 2025 / ePrint 2026/2999, 2026；分类 `1.1-A`；库内 slug `curated-2026-cnf-smt-differential-encodings`）。
- **原始链接**：https://eprint.iacr.org/2026/2999
- **严格边界**：在 4-bit S 盒（PRESENT/GIFT/SKINNY）上精确最小化并 256 点验证 DDT 的 CNF 与 MILP 约束，并交叉核验 PRESENT 4 轮 CP-SAT 差分最优权值；不含完整 31 轮 SAT 基准。

## 2. 核心方法与建模要点
- **问题**：将 4-bit S 盒的差分分布表（DDT）可行/禁戒转换集编码为 SAT CNF 或 MILP 线性不等式时，原始真值表含 $2^8 - |\text{DDT}_{>0}|$ 条禁戒点，直接编码子句冗余极高。
- **最小化流程**：调用 `sbox_analyzer.export_table_constraints` 对所有 256 个 $(\Delta_{\text{in}}, \Delta_{\text{out}})$ 布尔点运行 Quine–McCluskey 素蕴涵项生成 + 贪心集合覆盖，同步导出等价 CNF 子句与 MILP 线性不等式，并在全部 256 个点上逐点验证（所有可行点均满足全部子句、所有禁戒点均至少违反 1 条子句）。
- **求解器交叉验证**：使用 CP-SAT 求解 PRESENT 4 轮差分最优权值，与 CNF 精确 S 盒约束相互印证。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`2.267s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper curated-2026-cnf-smt-differential-encodings`
- **encodings**：`present={'cnf_clauses': 42, 'milp_inequalities': 42, 'allowed_transitions': 97, 'forbidden_transitions': 159, 'compression_ratio': 3.79, 'exact_verified': True}`, `gift={'cnf_clauses': 36, 'milp_inequalities': 36, 'allowed_transitions': 99, 'forbidden_transitions': 157, 'compression_ratio': 4.36, 'exact_verified': True}`, `skinny4={'cnf_clauses': 32, 'milp_inequalities': 32, 'allowed_transitions': 97, 'forbidden_transitions': 159, 'compression_ratio': 4.97, 'exact_verified': True}`
- **present_4r_cpsat_log2**：`-12.0`
- **present_4r_verified**：`True`

## 4. 易错陷阱与方法边界
- 仅验证禁戒点被排除而遗漏“可行点不得被误删”检查，会造成求解器伪不可满足（false UNSAT）。
- 不同 S 盒的 DDT 压缩比差异显著（本实测 SKINNY4 达 4.97x，PRESENT 为 3.79x），不可直接套用固定子句数假设。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper curated-2026-cnf-smt-differential-encodings --json`
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
