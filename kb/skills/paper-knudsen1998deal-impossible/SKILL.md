---
name: paper-knudsen1998deal-impossible
description: "Paper reproduction playbook for Lars R. Knudsen (1998, knudsen1998deal-impossible) - DEAL — A 128-Bit Block Cipher and the 5-Round Bijective Feistel Impossible Differential"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DES, CLEFIA, LBLOCK, impossible-differential, knudsen1998deal-impossible]
---

# 论文复现指南：DEAL — A 128-Bit Block Cipher and the 5-Round Bijective Feistel Impossible Differential（1998）

## 1. 论文信息与边界声明
- **论文**：Lars R. Knudsen, *"DEAL — A 128-Bit Block Cipher and the 5-Round Bijective Feistel Impossible Differential"*（AES Candidate Technical Report 1998，1998；库内 slug `knudsen1998deal-impossible`）。
- **原始链接**：https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/aes-development/deal-paper.pdf
- **关联算法**：`des`, `clefia`, `lblock`｜分类：`impossible-differential`。
- **严格边界**：Live 5-symbol U-Method proof of 5-round bijective Feistel ID.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_knudsen1998deal_impossible`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper knudsen1998deal-impossible`）。
- **实测核心指标**：
  - `paper_slug`: `knudsen1998deal-impossible`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live 5-symbol U-Method proves exact 5-round bijective Feistel impossible differential`
  - `metrics`: `{'max_proven_id_rounds': 5, 'witness': {'input_branch': 0, 'output_branch': 1, 'meet_round': 1, 'contradiction_branch': 1, 'fwd_at_meet': '0C', 'bwd_at_meet': '?D'}}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper knudsen1998deal-impossible
symagent repro-paper knudsen1998deal-impossible --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
