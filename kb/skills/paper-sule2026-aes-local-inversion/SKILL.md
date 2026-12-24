---
name: paper-sule2026-aes-local-inversion
description: "Paper reproduction playbook for Virendra Sule, Kunal Telangi (2026, sule2026localinversion) - Black Box Cryptanalysis of AES128."
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, AES, negative-result, cost-audit, cycle-finding, sule2026localinversion]
---

# 论文复现指南：AES-128 局部反演预印本负结果成本审计（arXiv:2608.22904）

## 1. 论文信息与边界声明
- **论文**：Virendra Sule, Kunal Telangi, *"Black Box Cryptanalysis of AES128"*（arXiv:2608.22904v2，2026，库内 slug `sule2026localinversion`，链接 `https://arxiv.org/abs/2608.22904`）。
- **复现边界**：Independent negative cost audit of AES-128 local-inversion preprint (~2^64 sequential calls; NOT a validated AES break)。严格遵循平台声明契约，不将降轮、组件级或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. 针对声称用局部反演/循环寻找攻破黑盒 AES-128 的预印本 `arXiv:2608.22904`，从随机映射理论（Flajolet–Odlyzko）与黑盒调用树下界进行严格独立审计。
2. 对于 128-bit 未知密钥，随机映射寻环期望需约 $2^{64}$ 次串联 AES 调用，起点落入环上的概率约 $2^{-63.67}$，且所谓“快速平方幂”在黑盒模型下仍需 $2^k$ 次叶子调用。

## 3. 平台复现思路与实测结果
- **复现思路**：调用 `aes_local_inversion.full_key_cost_audit()` 输出精确成本与负结果判定（`practical_black_box_10_round_break = False`，期望串联调用 $2^{64.0}$）。
- **实测验证结果**（`symagent paper-repro --paper sule2026localinversion`）：
  - `practical_black_box_10_round_break`: `False`
  - `expected_sequential_calls_log2`: `64.0`
  - `verified`: `True`

## 4. 复现关键要点与易错陷阱
- 科研平台必须敢于记录并复现**负结果与证伪审计**，防止未经同行评审的越界预印本污染基准库。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper sule2026localinversion
```
- 关联文件：`src/symagent/analysis/paper_reproductions_batch3.py`、`src/symagent/analysis/aes_local_inversion.py`
