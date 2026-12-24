---
name: paper-eprint2026-1865-polytopic-sieving
description: "Paper reproduction playbook for Stefan Kölbl (2026, eprint-2026-1865) - Polytopic Sieving: Practical Low-Data Key-Recovery Attacks on Reduced-Round AES."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, polytopic, low-data, diffusion, eprint-2026-1865]
---

# 论文复现指南：多面体筛选（Polytopic Sieving）与降轮 AES 低数据扩散（ePrint 2026/1865）

## 1. 论文信息与边界声明
- **论文**：Stefan Kölbl, *"Polytopic Sieving: Practical Low-Data Key-Recovery Attacks on Reduced-Round AES"*（ePrint 2026/1865，2026，库内 slug `eprint-2026-1865`，链接 `https://eprint.iacr.org/2026/1865`）。
- **复现边界**：AES 1-2 round diagonal->column->full-state polytopic diffusion check (24/24); not 5-round 2^61.7 sieving。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 多面体密码分析（Polytopic Cryptanalysis）追踪 $d$ 元组明文在多轮间的联合差分依赖；Polytopic Sieving 结合筛法在极低数据量下实现 4 轮（3 CP）与 5 轮（10 CP）AES-128 密钥恢复。
2. 核心依赖 1–2 轮 AES 单字节差分从单对角扩散为 1 列（4 字节）再扩散至全状态的严格代数结构。

## 3. 平台复现思路与实测结果
- **复现思路**：在 24 组随机状态上实测 AES 1–2 轮单字节差分扩散轨迹（第 1 轮精确 4 字节活跃、第 2 轮全扩散），验证 24/24 精确符合预期。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-1865`）：
  - `diffusion_trials_matched`: `24/24`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 5 轮 Polytopic Sieving 时间复杂度仍高达 $2^{61.7}$，且无法直接扩展到 10 轮完整 AES。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-1865
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/ciphers/aes.py`
