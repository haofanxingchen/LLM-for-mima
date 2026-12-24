---
name: paper-dcc2026-aes-mixture
description: "Paper reproduction playbook for Fan Yang, Tian Tian (2026, dcc-2026-mixture-differential) - Revisiting mixture-differential cryptanalysis on AES: new techniques and results."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, mixture-differential, exchange, DCC-2026]
---

# 论文复现指南：重审 AES 混合差分分析（DCC 2026）

## 1. 论文信息与边界声明
- **论文**：Fan Yang, Tian Tian, *"Revisiting mixture-differential cryptanalysis on AES: new techniques and results"*（Designs, Codes and Cryptography 94, 147 (2026)，2026，库内 slug `dcc-2026-mixture-differential`，链接 `https://doi.org/10.1007/s10623-026-01868-0`）。
- **复现边界**：Exact 4-round AES mixture/exchange identity verification over 48 random trials; not 10-round AES。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 系统改进 AES 上的混合差分（Mixture Differential）区分器与密钥恢复技术，在 6 轮 AES-128 上达到 $2^{22.88}$ 数据 / $2^{70.74}$ 时间，并扩展至 7 轮 AES-192/256。
2. 一切改进均根植于 4 完整轮 AES 的精确交换差分恒等式。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `aes_mixture_exchange.mixture_exchange_probe(trials=48, seed=42)` 在 48 组随机密钥与状态上验证 4 轮交换差分恒等式 **48/48 精确匹配**。
- **实测验证结果**（`symagent paper-repro --paper dcc-2026-mixture-differential`）：
  - `trials`: `48`
  - `four_round_matches`: `48`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 4 轮恒等式精确成立，但 6–7 轮攻击仍需极高时间复杂度且远未触及 10 轮完整 AES。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper dcc-2026-mixture-differential
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/aes_mixture_exchange.py`
