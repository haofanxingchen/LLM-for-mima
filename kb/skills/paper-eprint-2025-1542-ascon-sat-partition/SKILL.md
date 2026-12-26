---
name: paper-eprint-2025-1542-ascon-sat-partition
description: "Paper reproduction playbook for SAT-Based Space Partitioning and Applications to Ascon-Hash256 (2025, eprint-2025-1542-ascon-sat-partition): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Ascon, Ascon-Hash256, preimage, zero-sum, collision, SAT, eprint-2025-1542-ascon-sat-partition]
---

# 论文复现指南：Ascon-Hash256 原像/碰撞分析：截断碰撞、2 轮全行零和与差分界（2025）

## 1. 论文信息与边界声明
- **论文**：Guozhen Liu, Shun Li, Huina Li, Weidong Qiu, Siwei Sun, *"SAT-Based Space Partitioning and Applications to Ascon-Hash256"*（IACR ToSC / ePrint 2025/1542, 2025；分类 `1.2-J`；库内 slug `eprint-2025-1542-ascon-sat-partition`）。
- **原始链接**：https://eprint.iacr.org/2025/1542
- **严格边界**：在真实 Ascon-Hash 与 2 轮 Ascon-p 上现场完成 16-bit 截断碰撞、5-bit 立方全 5 行零和证明与 2 轮差分界；不含 3 轮 Ascon-Hash256 完整 SAT 空间划分原像。

## 2. 核心方法与建模要点
- **低次置换结构**：Ascon-p（320-bit, 5×64-bit 行）因 5-bit S 盒代数次数仅为 2，2 轮置换输出多项式代数次数至多 $2^2 = 4$，因此任意 5-bit 输入立方（$2^5=32$ 个输入）在 2 轮后输出异或和必严格全零！这一代数稀疏性也是 SAT 空间划分原像攻击的核心杠杆。
- **实证验证**：调用 `nextgen_primitives.sponge_truncated_collision_and_zerosum('ascon')` 在真实 `AsconHash` 上于 279 次评估内找到并核验 16-bit 截断碰撞（`0xc94b`），在 2 轮 Ascon-p 上用 5-bit 立方实证全部 **5/5** 输出行严格零和，并核验 2 轮 CP-SAT 差分界（`-8.0`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`26.402s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-1542-ascon-sat-partition`
- **ascon_16bit_collision_evals**：`279`
- **ascon_16bit_collision_digest**：`0xc94b`
- **ascon_2r_5bit_zero_sum_lanes**：`5`
- **ascon_2r_diff_log2**：`-8.0`

## 4. 易错陷阱与方法边界
- 2 轮 5-bit 立方零和是精确代数性质（次数 $\le 4 < 5$），但 3 轮次数增至 $\le 8$，需要 $\ge 9$-bit 立方或条件立方。
- Ascon-Hash 与 Ascon-Hash256（NIST SP 800-232 最终标准）的初始 IV 常量不同，复现标准向量时需核对 IV。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-1542-ascon-sat-partition --json`
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
- [ascon_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/ascon_trail.py)
