---
name: paper-xiang2024simon-trunc-tosc
description: "Paper reproduction playbook for Zejun Xiang (2024, xiang2024simon-trunc-tosc) - Links between Quantum Distinguishers Based on Simon's Algorithm and Truncated Differentials"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SIMON, quantum, xiang2024simon-trunc-tosc]
---

# 论文复现指南：Links between Quantum Distinguishers Based on Simon's Algorithm and Truncated Differentials（2024）

## 1. 论文信息与边界声明
- **论文**：Zejun Xiang, *"Links between Quantum Distinguishers Based on Simon's Algorithm and Truncated Differentials"*（ToSC 2024(2)，2024；库内 slug `xiang2024simon-trunc-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.296-321
- **关联算法**：`aes`, `simon`｜分类：`quantum`。
- **严格边界**：ToSC 2024 Simon Q2 period <-> probability-1 truncated differential on 3r Feistel

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes a formal equivalence connecting probability-1 truncated differentials and periodic structures exploited by Simon's quantum algorithm in Q2 superposition distinguishers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_xiang2024simon_trunc_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper xiang2024simon-trunc-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `xiang2024simon-trunc-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Xiang Simon-vs-Truncated-Differential equivalence verified exact on 3-round Feistel (period delta=f1(a0)^f1(a1))`
  - `metrics`: `{'simon_period_delta': 10, 'verified_inputs': 16, 'prob': 1.0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper xiang2024simon-trunc-tosc
symagent repro-paper xiang2024simon-trunc-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
