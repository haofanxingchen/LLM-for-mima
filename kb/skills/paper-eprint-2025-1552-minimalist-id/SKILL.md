---
name: paper-eprint-2025-1552-minimalist-id
description: "Paper reproduction playbook for Minimalist Model for Impossible Differentials (2025, eprint-2025-1552-minimalist-impossible-diff): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, impossible-differential, SKINNY, MIDORI, CP-SAT, minimalist, eprint-2025-1552-minimalist-impossible-diff]
---

# 论文复现指南：精简模型（Minimalist Model）自动证明不可能差分（2025）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Marie Euler, *"Minimalist Model for Impossible Differentials"*（ePrint 2025/1552, 2025；分类 `1.1-A`；库内 slug `eprint-2025-1552-minimalist-impossible-diff`）。
- **原始链接**：https://eprint.iacr.org/2025/1552
- **严格边界**：用精简 CP-SAT 可行性模型证明 SKINNY-64 5 轮与 MIDORI-64 4 轮单比特不可能差分；不含更长轮数密钥桥接矛盾。

## 2. 核心方法与建模要点
- **精简思路**：不可能差分判定只需要可行性（是否存在任一合法轨迹），无需对每个 S 盒编码精确概率权重。去掉权重变量后，仅保留 DDT 支撑集 $\{(a,b): \text{DDT}[a][b] > 0\}$ 与 GF(2) 线性层约束，CP-SAT 求解器即可在毫秒至秒级证明 `INFEASIBLE`。
- **平台验证**：调用 `impossible.search_single_bit` 在非比特置换 SPN（SKINNY-64 5 轮与 MIDORI-64 4 轮）上枚举稀疏单比特输入/输出差分对，以 CP-SAT 不可满足性直接给出机器可复核证明。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.537s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-1552-minimalist-impossible-diff`
- **skinny_5r**：`impossible=True`, `checked_pairs=1`, `input_diff=0002000000000000`, `output_diff=0020000000000000`
- **midori_4r**：`impossible=True`, `checked_pairs=1`, `input_diff=0002000000000000`, `output_diff=0020000000000000`

## 4. 易错陷阱与方法边界
- 若仅建模截断（活跃/非活跃字节）而不建模精确 DDT 零项，会漏掉利用 S 盒内部结构产生的不可能差分。
- 返回 `UNKNOWN`（超时）绝不能等同于 `INFEASIBLE`（不可能差分证明）。

## 5. 复现入口与关联文件
- Agent 工具：`check_impossible_differential`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-1552-minimalist-impossible-diff --json`
- [impossible.py](file:///d:/毕设相关/symagent/src/symagent/analysis/impossible.py)
- [spn_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/spn_ciphers.py)
