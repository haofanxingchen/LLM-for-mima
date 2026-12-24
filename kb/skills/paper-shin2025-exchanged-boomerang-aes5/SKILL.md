---
name: paper-shin2025-exchanged-boomerang-aes5
description: "Paper reproduction playbook for Hanbeom Shin, Seonkyu Kim, Byoungjin Seok, Dongjae Lee, Deukjo Hong, Jaechul Sung, Seokhie Hong (2025, eprint-2025-248) - New Exchanged Boomerang Distinguishers for 5-Round AES."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, boomerang, exchanged-boomerang, AES, reduced-round, eprint-2025-248]
---

# 论文复现指南：5 轮 AES 新型交换回旋镖区分器（ePrint 2025/248）

## 1. 论文信息与边界声明
- **论文**：Hanbeom Shin, Seonkyu Kim, Byoungjin Seok, Dongjae Lee, Deukjo Hong, Jaechul Sung, Seokhie Hong, *"New Exchanged Boomerang Distinguishers for 5-Round AES"*（ePrint 2025/248，2025，库内 slug `eprint-2025-248`，链接 `https://eprint.iacr.org/2025/248`）。
- **复现边界**：AES 4-round exchange identity (24/24) + AES S-box BCT uniformity (=6) building-block verification; not 10-round AES。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 结合 4 轮 AES 精确交换差分恒等式与 friend-pair 技巧，提出 massive/multiple exchanged boomerang 区分器，降低 5 轮 AES 区分器的数据与时间复杂度。
2. 核心依赖 4 轮交换结构与 AES S 盒回旋镖均匀度 $\beta=6$ 的精确刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：在 AES-128 上验证 4 轮交换差分恒等式（24/24 精确成立）以及 AES S 盒回旋镖均匀度 $\beta=6$，复现该攻击的两大核心构建块。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-248`）：
  - `exchange_4r_matches`: `24`
  - `aes_boomerang_uniformity`: `6`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 明确轮数边界为 5/10 轮 reduced-round 区分器，绝不可宣称为 10 轮完整 AES 破解。
- 交换关系依赖完整轮 MixColumns 结构。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-248
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/aes_mixture_exchange.py`
