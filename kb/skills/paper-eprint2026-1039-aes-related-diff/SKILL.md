---
name: paper-eprint2026-1039-aes-related-diff
description: "Paper reproduction playbook for Xueping Yan, Lin Tan, Wenfeng Qi (2026, eprint-2026-1039) - Related-Differential Distinguishers on up to 7 Rounds of AES."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, related-differential, distinguisher, eprint-2026-1039]
---

# 论文复现指南：最多 7 轮 AES 相关差分区分器基础（ePrint 2026/1039）

## 1. 论文信息与边界声明
- **论文**：Xueping Yan, Lin Tan, Wenfeng Qi, *"Related-Differential Distinguishers on up to 7 Rounds of AES"*（ePrint 2026/1039 (ASIACRYPT 2026 minor revision)，2026，库内 slug `eprint-2026-1039`，链接 `https://eprint.iacr.org/2026/1039`）。
- **复现边界**：3-round AES active S-box bound (9) + 3-full-round integral distinguisher baseline; not 7-round 2^125.6 distinguisher。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 构造利用多重相关差分结构统计偏差的 5–7 轮 AES 秘密密钥区分器（7 轮需约 $2^{125.6}$ 数据），证明即使在宽轨迹保护下高轮仍存在微弱结构统计特征。
2. 前 3 轮宽轨迹活跃 S 盒下界为 9，且 3 完整轮具备 16/16 字节平衡积分性质。

## 3. 平台复现思路与实测结果
- **复现思路**：联合验证 3 轮 AES 活跃 S 盒下界（`9`）与 3 完整轮积分区分器（`16/16` 字节平衡），建立低轮精确基线。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-1039`）：
  - `aes_3r_active_sboxes`: `9`
  - `aes_3r_balanced_bytes`: `16`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 7 轮 $2^{125.6}$ 是理论秘密密钥区分器，而非密钥恢复，更不是 10 轮破解。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-1039
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/aes_active.py`、`src/symagent/analysis/aes_integral.py`
