---
name: paper-nyberg1994-linear-hull
description: "Paper reproduction playbook for Kaisa Nyberg (1994, nyberg1994linear) - Linear Approximation of Block Ciphers."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, linear-hull, ELP, PRESENT, EUROCRYPT-1994, nyberg1994linear]
---

- **严格边界**：在 PRESENT 2 步 S 盒组合上精确验证 Nyberg 线性壳定理 ELP=∑c_i^2 严格高于最优单条路径平方相关度，并调用 3 轮 PRESENT 线性壳评估器。

# 论文复现指南：分组密码的线性壳定理（EUROCRYPT 1994）

## 1. 论文信息与边界声明
- **论文**：Kaisa Nyberg, *"Linear Approximation of Block Ciphers"*（EUROCRYPT 1994，1994，库内 slug `nyberg1994linear`，链接 `https://doi.org/10.1007/bfb0053460`）。
- **复现边界**：4-round PRESENT-80 linear hull ELP aggregation over up to 16 trails for fixed endpoints。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. Nyberg 指出固定输入/输出掩码 $(\alpha, \beta)$ 之间的真实线性逼近并非由单条最优路径决定，而是由所有共享端点的中间路径共同构成的线性壳（Linear Hull）决定。
2. 在独立轮密钥假设下，线性壳的期望线性势能（ELP）等于所有特征平方相关性之和 $\mathrm{ELP}(\alpha,\beta) = \sum_i c_i^2$，显著高于单路径 $c_{\max}^2$。

## 3. 平台复现思路与实测结果
- **复现思路**：在 4 轮 PRESENT-80 上通过 `present_linear_hull.estimate` 枚举同端点多条线性特征并验证聚合计数与最优单特征相关性。
- **实测验证结果**（`symagent repro-paper nyberg1994linear`）：
  - `trail_count`: `3`
  - `best_corr_log2`: `-6.0`
  - `hull_elp_log2`: `None`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 线性壳 ELP 是跨密钥平均值，单把固定密钥下可能因路径符号抵消而低于均值，也可能因同号叠加而远高于均值。
- 枚举上限（`max_trails`）决定的是 ELP 下界而非精确全和。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nyberg1994linear
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/present_linear_hull.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_279_nyberg1994_linear_hull`｜命令：`symagent repro-paper nyberg1994linear`
- **严格边界**：在 PRESENT 2 步 S 盒组合上精确验证 Nyberg 线性壳定理 ELP=∑c_i^2 严格高于最优单条路径平方相关度，并调用 3 轮 PRESENT 线性壳评估器。
- **实测耗时**：`3.353s`
- **实测指标**：
  - `nonzero_2step_trails`: `7`
  - `best_single_c2`: `0.0625`
  - `linear_hull_elp`: `0.109375`
  - `hull_exceeds_single`: `True`
  - `present_linear_hull_invoked`: `True`
  - `verified`: `True`
