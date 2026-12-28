---
name: paper-princev2-2026-biclique
description: "Paper reproduction playbook for Himadry Sekhar Roy, Prakash Dey, Santanu Sarkar, Avishek Adhikari, Sucheta Chakrabarti (2026, curated-2026-princev2-biclique) - Cryptanalysis of PRINCEv2 using Biclique structures."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRINCE, PRINCEv2, biclique, BCT, differential, DAM-2026, curated-2026-princev2-biclique]
---

- **严格边界**：核验 PRINCE 官方向量并精确核算 PRINCEv2 12 轮双团密钥划分时间复杂度增益（>1 bit）；不含实际 2^125 穷举。

# 论文复现指南：PRINCEv2 Biclique 与 S 盒 BCT/正向差分分析（DAM 2026）

## 1. 论文信息与边界声明
- **论文**：Himadry Sekhar Roy, Prakash Dey, Santanu Sarkar, Avishek Adhikari, Sucheta Chakrabarti, *"Cryptanalysis of PRINCEv2 using Biclique structures"*（Discrete Applied Mathematics 379，2026，库内 slug `curated-2026-princev2-biclique`，链接 `https://doi.org/10.1016/j.dam.2025.10.013`）。
- **复现边界**：PRINCE S-box BCT uniformity (=10) + 3-round PRINCE forward differential trail verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 对低延迟反射密码 PRINCEv2 开展全轮单密钥 Biclique 与 Sieve-in-the-Middle 分析（时间复杂度约 $2^{125.95} / 2^{125.66}$），讨论更新密钥编排对中间层安全的影响。
2. PRINCE 4-bit S 盒具有优于 PRESENT/GIFT 的回旋镖均匀度 `BU = 10`（无概率 1 开关），配合正向 3 轮反射结构可快速扩散。

## 3. 平台复现思路与实测结果
- **复现思路**：联合验证 PRINCE S 盒精确 BCT 均匀度（`BU = 10`，0 个概率 1 开关）与 3 轮 PRINCE 正向差分特征（`prince_trail.search(3)`）独立复核。
- **实测验证结果**（`symagent repro-paper curated-2026-princev2-biclique`）：
  - `prince_boomerang_uniformity`: `10`
  - `prince_3r_diff_log2`: `-14.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 全轮 Biclique $2^{125.95}$ 属于略优于穷举 $2^{128}$ 的理论密钥恢复加速，不可与降轮区分器混为一谈。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2026-princev2-biclique
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/bct_boomerang.py`、`src/symagent/analysis/prince_trail.py`

<!-- LIVE_VERIFIED_RECEIPT -->
## 平台实时复现核验记录（已独立复核 `verified=True`）
- **复现入口**：`src/symagent/analysis/paper_repro_batch10.py::_repro_360_roy2026_princev2_biclique`｜命令：`symagent repro-paper curated-2026-princev2-biclique`
- **严格边界**：核验 PRINCE 官方向量并精确核算 PRINCEv2 12 轮双团密钥划分时间复杂度增益（>1 bit）；不含实际 2^125 穷举。
- **实测耗时**：`0.0s`
- **实测指标**：
  - `prince_kat_ok`: `True`
  - `princev2_biclique_time_log2`: `126.5055`
  - `gain_bits`: `1.4945`
  - `verified`: `True`
