---
name: paper-sun2026-gift64-diff-hull
description: "Paper reproduction playbook for Ling Sun (2026, sun2026giftdiff) - A Deeper Look at Related-Key Differentials of GIFT-64: From Trails to Differentials."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, GIFT, block-cipher, differential, clustering, sun2026giftdiff]
---

# 论文复现指南：GIFT-64 差分特征与相关密钥聚类深度分析（2026）

## 1. 论文信息与边界声明
- **论文**：Ling Sun, *"A Deeper Look at Related-Key Differentials of GIFT-64: From Trails to Differentials"*（ToSC 2026，2026，库内 slug `sun2026giftdiff`，链接 `https://doi.org/10.46586/tosc.av7ta6k5chw2`）。
- **复现边界**：3-round GIFT-64 optimal single-key differential trail & independent DDT/PermBits verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 深入分析 GIFT-64 长期使用的 18 轮相关密钥差分特征，揭示其强密钥依赖性与 32 条最优自抵消核心路径的右密钥空间两两不相交现象，说明不能盲目叠加不同路径概率。
2. 精确的 GIFT-64 单密钥/相关密钥 DDT + PermBits 建模是分析路径依赖的基础。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `gift_diff.search(3)` 求得 3 轮 GIFT-64 精确最优差分特征并独立复核 DDT 与 `PermBits` 一致性。
- **实测验证结果**（`symagent paper-repro --paper sun2026giftdiff`）：
  - `gift_3r_diff_log2`: `-7.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 多路径聚类时必须核验不同路径的右密钥空间是否相交，盲目相加会导致高估真实差分概率。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper sun2026giftdiff
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/gift_diff.py`
