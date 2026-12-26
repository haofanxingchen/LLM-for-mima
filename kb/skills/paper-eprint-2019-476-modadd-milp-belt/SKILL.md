---
name: paper-eprint-2019-476-modadd-milp-belt
description: "Paper reproduction playbook for On MILP-Based Automatic Search for Differential Trails Through Modular Additions with Application to Bel-T (2019, eprint-2019-476): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, modular-addition, Lipmaa-Moriai, ARX, Bel-T, SPECK, CipherDAG, eprint-2019-476]
---

# 论文复现指南：模加差分 MILP/CP-SAT 自动化建模（Lipmaa–Moriai、CipherDAG 与 Bel-T）（2019）

## 1. 论文信息与边界声明
- **论文**：Muhammad ElSheikh, Ahmed Abdelkhalek, Amr M. Youssef, *"On MILP-Based Automatic Search for Differential Trails Through Modular Additions with Application to Bel-T"*（AFRICACRYPT 2019 / ePrint 2019/476, 2019；分类 `1.1-B`；库内 slug `eprint-2019-476`）。
- **原始链接**：https://eprint.iacr.org/2019/476
- **严格边界**：核验 32-bit Lipmaa–Moriai 模加精确差分公式、CipherDAG 双条件模加 CP-SAT（SPECK32-3r）与 Bel-T 1 轮活跃门；不含全轮 Bel-T 模加差分 MILP。

## 2. 核心方法与建模要点
- **Lipmaa–Moriai 精确判定**：对 32-bit 模加 $z = (x + y) \bmod 2^{32}$，输入输出差分 $(\alpha, \beta \to \gamma)$ 合法当且仅当最低位 $\alpha_0 \oplus \beta_0 \oplus \gamma_0 = 0$ 且对每位 $i \ge 1$ 当 $\alpha_{i-1}=\beta_{i-1}=\gamma_{i-1}$ 时有 $\alpha_i \oplus \beta_i \oplus \gamma_i = \alpha_{i-1}$，差分权值等于非全等位个数。
- **复现验证**：核验 `arx.add_diff_prob` 在最高位抵消（概率 `1.0`）与最低位进位（概率 `0.25`）上的精确值；调用双条件编码的 `cipher_ir.analyze_preset_dag('speck32', 3)` 证明 SPECK32 3 轮最优 `-3.0`；并验证 `belt_trail.search(1)`（17 活跃门）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`26.723s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2019-476`
- **lm_msb_cancel_prob**：`1.0`
- **lm_lsb_carry_prob**：`0.25`
- **cipher_dag_speck32_3r_log2**：`-3.0`
- **belt_1r_active_bits**：`17`

## 4. 易错陷阱与方法边界
- 在 CP-SAT/MILP 中建模 `eq = (a == b == c)` 时若只加单向蕴含 `eq => (a==b==c)` 会允许求解器伪造 `eq=0` 绕过合法性约束，必须双向约束。
- 注意区分原始概率 `0.25` 与对数权值 `-2.0` 的函数返回口径。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_cipher_dag`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2019-476 --json`
- [arx.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx.py)
- [cipher_ir.py](file:///d:/毕设相关/symagent/src/symagent/analysis/cipher_ir.py)
- [belt_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/belt_trail.py)
