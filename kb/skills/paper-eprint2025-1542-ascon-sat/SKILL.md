---
name: paper-eprint2025-1542-ascon-sat
description: "Paper reproduction playbook for Guozhen Liu, Shun Li, Huina Li, Weidong Qiu, Siwei Sun (2025, eprint-2025-1542) - SAT-Based Space Partitioning and Applications to Ascon-Hash256."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, Ascon, SAT, space-partitioning, hash, ToSC-2025, eprint-2025-1542]
---

# 论文复现指南：SAT 空间划分与 Ascon-Hash256 分析（ToSC 2025）

## 1. 论文信息与边界声明
- **论文**：Guozhen Liu, Shun Li, Huina Li, Weidong Qiu, Siwei Sun, *"SAT-Based Space Partitioning and Applications to Ascon-Hash256"*（IACR TOSC 2025 / ePrint 2025/1542，2025，库内 slug `eprint-2025-1542`，链接 `https://eprint.iacr.org/2025/1542`）。
- **复现边界**：Ascon 320-bit permutation 1-round differential trail verification; not full 3-round Ascon-Hash256 preimage。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 通过 SAT 空间划分与组合项链枚举，将 Ascon-Hash256 降轮搜索空间切分为可独立求解的子问题，改进了 3 轮 Ascon-Hash256 的原像与碰撞复杂度。
2. 底层依托 Ascon 320-bit 置换的 5-bit S 盒非线性层与 64-bit 行旋转线性层的精确比特建模。

## 3. 平台复现思路与实测结果
- **复现思路**：运行 `ascon_trail.search(1)` 验证 Ascon 320-bit 置换 1 轮精确 5-bit S 盒差分特征与独立 DDT/线性层复核。
- **实测验证结果**（`symagent paper-repro --paper eprint-2025-1542`）：
  - `probability_log2`: `-2.0`
  - `active_sboxes`: `1`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- Ascon 置换状态宽达 320 比特（64 个并行 5-bit S 盒），高轮数精确 SAT 搜索需结合对称破缺与空间划分。
- 本复现验证 1 轮置换差分模型，不复现论文完整的 3 轮 $2^{160.75}$ 原像攻击。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2025-1542
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch2.py`、`src/symagent/analysis/ascon_trail.py`
