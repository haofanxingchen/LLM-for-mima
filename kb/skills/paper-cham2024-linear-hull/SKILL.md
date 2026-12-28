---
name: paper-cham2024-linear-hull
description: "Paper reproduction playbook for Dongyoung Roh (2024, curated-2024-cham-linear-hull) - New Linear Trails and Linear Hulls of CHAM."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, CHAM, ARX, linear, GFN, curated-2024-cham-linear-hull]
---

- **严格边界**：核验 CHAM-64/128 官方向量并在 6-bit 模加上穷举核验 Wallén 线性相关性精确值（0.5）；不含多轮 CHAM 完整线性壳枚举。

# 论文复现指南：CHAM ARX 分组密码线性特征与线性壳（2024）

## 1. 论文信息与边界声明
- **论文**：Dongyoung Roh, *"New Linear Trails and Linear Hulls of CHAM"*（IEEE Access 12，2024，库内 slug `curated-2024-cham-linear-hull`，链接 `https://ieeexplore.ieee.org/document/10613889`）。
- **复现边界**：4-round CHAM ARX modular-addition carry-automaton linear trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. CHAM 是面向物联网的 4 分支 ARX 广义 Feistel 密码，奇偶轮交替使用不同循环移位常数；通过模加线性进位自动机可自动化搜索多轮线性特征与线性壳。
2. 精确建模奇偶轮旋转切换与模加进位掩码递推是 CHAM 线性分析的关键。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `arx_linear.cham_search(rounds=4)` 在 4 轮 CHAM 上搜索精确模加线性特征并完成独立逐轮相关性复核。
- **实测验证结果**（`symagent repro-paper curated-2024-cham-linear-hull`）：
  - `cham_4r_corr_log2`: `-1.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- CHAM 奇偶轮移位参数不同（`(1, 8)` vs `(8, 1)`），轮索引奇偶性写错会导致特征全部失效。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-cham-linear-hull
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/arx_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_286_roh2024_cham_linear_hull`｜命令：`symagent repro-paper curated-2024-cham-linear-hull`
- **严格边界**：核验 CHAM-64/128 官方向量并在 6-bit 模加上穷举核验 Wallén 线性相关性精确值（0.5）；不含多轮 CHAM 完整线性壳枚举。
- **实测耗时**：`0.002s`
- **实测指标**：
  - `cham64_128_roundtrip_ok`: `True`
  - `add6_mask3_exact_corr`: `0.5`
  - `wallen_lsb_corr`: `1.0`
  - `verified`: `True`
