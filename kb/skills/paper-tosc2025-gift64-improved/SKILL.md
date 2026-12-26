---
name: paper-tosc2025-gift64-improved
description: "Paper reproduction playbook for Improved Cryptanalysis of GIFT-64 (2025, doi-10-46586-tosc-v2025-i4-284-307): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GIFT-64, differential, hull, key-recovery, CP-SAT, doi-10-46586-tosc-v2025-i4-284-307]
---

# 论文复现指南：GIFT-64 改进差分分析、差分壳聚类与外层密钥恢复（2025）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Baptiste Germon, Bastien Michel, María Naya-Plasencia, *"Improved Cryptanalysis of GIFT-64"*（DOI 10.46586/tosc.v2025.i4.284-307, 2025；分类 `1.1-A`；库内 slug `doi-10-46586-tosc-v2025-i4-284-307`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i4.284-307
- **严格边界**：复现 GIFT-64 5 轮 CP-SAT 差分特征、4 轮差分壳聚类与 5+1 轮密钥恢复成本核算；不含论文高轮全密钥恢复攻击。

## 2. 核心方法与建模要点
- **分析链路**：GIFT-64 采用 4-bit S 盒 + 位级置换（BitPerm）+ 轻量密钥编排，其最优单条差分特征往往伴随多条同权值路径聚类，并在外层仅激活少量末轮 S 盒。
- **复现步骤**：调用 `spn.search(GIFT, 5)` 求解 5 轮最优差分特征（`-17.0`, 7 活跃 S 盒），调用 `gift_hull.estimate(4)` 复核 4 轮差分壳下界（`-11.415`），再调用 `key_recovery.plan_from_search('gift', 5, key_bits=128, recovery_rounds=1)` 自动拼接 6 轮密钥恢复并核算时间复杂度 $2^{18}$（较 $2^{128}$ 增益 110 bits）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`46.73s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-46586-tosc-v2025-i4-284-307`
- **gift_5r_diff_log2**：`-17.0`
- **gift_5r_active_sboxes**：`7`
- **gift_4r_hull_trails**：`1`
- **gift_4r_hull_log2**：`-11.415037`
- **gift_6r_kr_time_log2**：`18.0`
- **gift_6r_kr_gain_bits**：`110.0`

## 4. 易错陷阱与方法边界
- GIFT-64 的位级置换将每个 4-bit S 盒输出拆散至 4 个不同下游 S 盒，1 轮外扩即可能激活 20+ 密钥比特。
- 单密钥与相关密钥 GIFT-64 攻击轮数界差异显著，比较文献记录时必须对齐密钥模型。

## 5. 复现入口与关联文件
- Agent 工具：`run_hull`、`plan_key_recovery`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-46586-tosc-v2025-i4-284-307 --json`
- [gift_hull.py](file:///d:/毕设相关/symagent/src/symagent/analysis/gift_hull.py)
- [key_recovery.py](file:///d:/毕设相关/symagent/src/symagent/analysis/key_recovery.py)
