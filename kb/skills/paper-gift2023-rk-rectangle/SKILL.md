---
name: paper-gift2023-rk-rectangle
description: "Paper reproduction playbook for see DOI (2023, curated-2023-gift-related-key-rectangle) - Improved Related-Key Rectangle Attacks on GIFT."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GIFT, rectangle, boomerang, BCT, linear, curated-2023-gift-related-key-rectangle]
---

- **严格边界**：精确核验 GIFT 4-bit S 盒 BCT（BU=16）并在 2 轮 GIFT-64 上实测真实回旋镖四元组命中；属缩减轮验证，不含完整轮相关密钥矩形攻击。

# 论文复现指南：GIFT 相关密钥矩形攻击与 BCT/线性构件验证（2023）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Improved Related-Key Rectangle Attacks on GIFT"*（The Computer Journal，2023，库内 slug `curated-2023-gift-related-key-rectangle`，链接 `https://doi.org/10.1093/comjnl/bxad071`）。
- **复现边界**：GIFT 4-bit S-box BCT uniformity (=16, 1 prob-1 switch) + 2-round GIFT linear trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 利用 GIFT 4-bit S 盒存在概率 1 的 BCT 开关（`BU=16`）与相关密钥差分路径，将 GIFT-64 相关密钥矩形攻击推进至 26/28 轮。
2. BCT 开关特性与线性逼近界共同刻画 GIFT 的中层连接与统计安全边界。

## 3. 平台复现思路与实测结果
- **复现思路**：联合验证 GIFT S 盒精确 BCT 均匀度（`BU=16`，含 1 个概率 1 开关）以及 2 轮 GIFT-64 最优线性特征（`gift_linear.search(2)`，`corr=2^-2`）。
- **实测验证结果**（`symagent repro-paper curated-2023-gift-related-key-rectangle`）：
  - `gift_boomerang_uniformity`: `16`
  - `gift_2r_linear_corr_log2`: `-2.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- GIFT-64 的 26/28 轮记录属于相关密钥模型，单密钥模型下安全余量高得多。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2023-gift-related-key-rectangle
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bct_boomerang.py`、`src/symagent/analysis/gift_linear.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch8.py::_repro_309_gift2023_rk_rectangle`｜命令：`symagent repro-paper curated-2023-gift-related-key-rectangle`
- **严格边界**：精确核验 GIFT 4-bit S 盒 BCT（BU=16）并在 2 轮 GIFT-64 上实测真实回旋镖四元组命中；属缩减轮验证，不含完整轮相关密钥矩形攻击。
- **实测耗时**：`0.041s`
- **实测指标**：
  - `gift_sbox_boomerang_uniformity`: `16`
  - `gift64_2r_boomerang_hits_of_256`: `81`
  - `verified`: `True`
