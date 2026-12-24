---
name: paper-eprint2026-1563-aes4-cond-linear
description: "Paper reproduction playbook for Cheng Che, Tian Tian, Jing Yang, Fan Yang (2026, eprint-2026-1563) - A Generalized Framework for Conditional Linear Cryptanalysis and Its Application to AES-Like Ciphers."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, conditional-linear, linear, wide-trail, eprint-2026-1563]
---

# 论文复现指南：广义条件线性密码分析与 AES 线性下界（ePrint 2026/1563）

## 1. 论文信息与边界声明
- **论文**：Cheng Che, Tian Tian, Jing Yang, Fan Yang, *"A Generalized Framework for Conditional Linear Cryptanalysis and Its Application to AES-Like Ciphers"*（ePrint 2026/1563，2026，库内 slug `eprint-2026-1563`，链接 `https://eprint.iacr.org/2026/1563`）。
- **复现边界**：4-round AES wide-trail linear minimum active S-box lower bound (=25); structural lower bound only。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 提出广义条件线性密码分析框架，通过对明文施加特定线性/差分条件在降轮 AES（4 轮）上放大线性相关性并实现条件线性密钥恢复。
2. 在无条件标准模型下，4 轮 AES 宽轨迹线性最小活跃 S 盒下界严格为 25。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `aes_active.search_linear(4)` 验证 4 轮 AES 宽轨迹最小线性活跃 S 盒精确为 `25`，为条件线性加速提供无条件基准对照。
- **实测验证结果**（`symagent paper-repro --paper eprint-2026-1563`）：
  - `aes_4r_linear_active_sboxes`: `25`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 4 轮条件线性密钥恢复复杂度仍高达 $2^{115.28}$，且仅覆盖 4/10 轮，不威胁完整 AES-128。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2026-1563
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/aes_active.py`
