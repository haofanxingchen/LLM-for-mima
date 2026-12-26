---
name: paper-eprint-2025-1259-ascon-preimage
description: "Paper reproduction playbook for Preimage-type Attacks for Reduced Ascon-Hash: Application to Ed25519 (2025, eprint-2025-1259-ascon-preimage): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Ascon, Ascon-Hash, preimage, S-box, sponge, CP-SAT, eprint-2025-1259-ascon-preimage]
---

# 论文复现指南：Ascon-Hash 5-bit 二次 S 盒性质与缩减轮 CP-SAT 差分核验（2025）

## 1. 论文信息与边界声明
- **论文**：Marcel Nageler, Lorenz Schmid, Maria Eichlseder, *"Preimage-type Attacks for Reduced Ascon-Hash: Application to Ed25519"*（SAC 2025 / ePrint 2025/1259, 2025；分类 `1.2-J`；库内 slug `eprint-2025-1259-ascon-preimage`）。
- **原始链接**：https://eprint.iacr.org/2025/1259
- **严格边界**：直接从位片方程提取并验证 Ascon 5-bit S 盒（二次代数次数、DU=8、NL=8）及 2 轮 CP-SAT 差分特征；不含 3–4 轮 Ascon-Hash 完整原像求解。

## 2. 核心方法与建模要点
- **代数根基**：Ascon 原像/零和攻击的核心优势来自其 5-bit 位片 S 盒的**代数次数仅为 2**（二次布尔映射），且线性层 $\Sigma_i$ 仅按行做 3 项循环异或，使前几轮代数方程次数增长缓慢且易于线性化/猜测。
- **复现步骤**：直接从 Ascon 官方位片逻辑门方程重构 32 项真值表，用 `spn.sbox_profile` 独立验证 `algebraic_degree = 2`、`DU = 8`、`NL = 8.0`，并用 `ascon_trail.search(rounds=2)` 验证 Ascon 2 轮最优差分特征（`-8.0`, 4 活跃 S 盒）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`25.434s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-1259-ascon-preimage`
- **ascon_sbox5_du**：`8`
- **ascon_sbox5_nl**：`8.0`
- **ascon_sbox5_algebraic_degree**：`2`
- **ascon_2r_diff_log2**：`-8.0`
- **ascon_2r_active_sboxes**：`4`

## 4. 易错陷阱与方法边界
- Ascon 5-bit S 盒不是单纯的 Keccak $\chi_5$，其前后包含仿射层（异或与第 2 位取反），务必直接从位片公式导出核对。
- 2 轮差分界与 S 盒二次性是基础结构性质，不等价于 3–4 轮 Ascon-Hash 原像求解器。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-1259-ascon-preimage --json`
- [ascon_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/ascon_trail.py)
- [ascon.py](file:///d:/毕设相关/symagent/src/symagent/ciphers/ascon.py)
