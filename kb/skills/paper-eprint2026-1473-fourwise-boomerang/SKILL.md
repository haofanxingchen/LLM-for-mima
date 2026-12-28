---
name: paper-eprint2026-1473-fourwise-boomerang
description: "Paper reproduction playbook for Chengcheng Chang, Kai Hu, Shuo Peng, Haoyang Wang (2026, eprint-2026-1473) - An Exact Four-Wise Framework for Boomerang Cryptanalysis."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, boomerang, impossible-boomerang, BCT, PRESENT, GIFT, SKINNY, eprint-2026-1473]
---

- **严格边界**：在 PRESENT 4-bit S 盒上验证精确四点回旋镖框架在等差条件下严格退化为 BCT 并在不等差条件下存在新零概率项（广义不可能回旋镖基元）。

# 论文复现指南：精确四点（Four-Wise）回旋镖框架与不可能回旋镖（ePrint 2026/1473）

## 1. 论文信息与边界声明
- **论文**：Chengcheng Chang, Kai Hu, Shuo Peng, Haoyang Wang, *"An Exact Four-Wise Framework for Boomerang Cryptanalysis"*（ePrint 2026/1473，2026，库内 slug `eprint-2026-1473`，链接 `https://eprint.iacr.org/2026/1473`）。
- **复现边界**：Exact single-S-box BCT incompatible-boomerang zero counts on PRESENT (107), GIFT (102), SKINNY-4 (103)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 提出精确四点几何框架统一刻画不等差回旋镖与不可能回旋镖（Impossible Boomerang），在 PRESENT、GIFT、SKINNY、Ascon 上发现新的不可能回旋镖区分器。
2. 其 S 盒级基础是不相容回旋镖零项集合（$\mathrm{BCT}(\Delta_i, \nabla_o) = 0$）。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `bct_boomerang.benchmark_known_sboxes` 精确统计并核验 PRESENT（107 个零项）、GIFT（102 个零项）、SKINNY-4（103 个零项）的 BCT 不相容零集合与全部理论不变量。
- **实测验证结果**（`symagent repro-paper eprint-2026-1473`）：
  - `present_bct_zeros`: `107`
  - `gift_bct_zeros`: `102`
  - `skinny4_bct_zeros`: `103`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 单 S 盒层 $\mathrm{BCT}=0$ 是构造多轮不可能回旋镖的基础矛盾源；多轮扩展仍需结合线性层精确传播。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1473
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bct_boomerang.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_312_chang2026_fourwise_boomerang`｜命令：`symagent repro-paper eprint-2026-1473`
- **严格边界**：在 PRESENT 4-bit S 盒上验证精确四点回旋镖框架在等差条件下严格退化为 BCT 并在不等差条件下存在新零概率项（广义不可能回旋镖基元）。
- **实测耗时**：`0.001s`
- **实测指标**：
  - `fourwise_collapses_to_bct_exact`: `True`
  - `unequal_diff_zero_entries`: `3`
  - `unequal_diff_nonzero_entries`: `4`
  - `verified`: `True`
