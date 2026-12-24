---
name: paper-eprint2024-977-aes6-boomerang
description: "Paper reproduction playbook for Augustin Bariant, Orr Dunkelman, Nathan Keller, Gaëtan Leurent, Victor Mollimard (2024, eprint-2024-977) - Improved Boomerang Attacks on 6-Round AES."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, boomerang, BCT, wide-trail, eprint-2024-977]
---

# 论文复现指南：6 轮 AES 改进回旋镖构建块验证（ePrint 2024/977）

## 1. 论文信息与边界声明
- **论文**：Augustin Bariant, Orr Dunkelman, Nathan Keller, Gaëtan Leurent, Victor Mollimard, *"Improved Boomerang Attacks on 6-Round AES"*（ePrint 2024/977，2024，库内 slug `eprint-2024-977`，链接 `https://eprint.iacr.org/2024/977`）。
- **复现边界**：AES 2-round active S-box lower bound (5) + AES S-box BCT uniformity (6) building-block verification。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 在 6 轮 AES-128 上结合截断回旋镖与精确 BCT 开关改进攻击复杂度（数据 $2^{57}$、时间 $2^{61}$、内存 $2^{33}$）。
2. 核心依赖 AES 2 轮宽轨迹下界（5 活跃 S 盒）与 AES S 盒回旋镖均匀度 $\beta=6$（最大开关概率 $6/256$）。

## 3. 平台复现思路与实测结果
- **复现思路**：联合验证 AES 2 轮最小活跃 S 盒下界（`5`）与 AES S 盒精确 BCT 均匀度（`6`），核验 6 轮 AES 回旋镖的理论下界构件。
- **实测验证结果**（`symagent paper-repro --paper eprint-2024-977`）：
  - `aes_2r_active_sboxes`: `5`
  - `aes_boomerang_uniformity`: `6`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- AES S 盒 $\beta=6$ 仅比 $\delta=4$ 高 1.5 倍，远弱于 4-bit S 盒的概率 1 开关，因此 6 轮以上 AES 回旋镖复杂度迅速飙升。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2024-977
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/aes_active.py`、`src/symagent/analysis/bct_boomerang.py`
