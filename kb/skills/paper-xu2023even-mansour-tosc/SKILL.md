---
name: paper-xu2023even-mansour-tosc
description: "Paper reproduction playbook for Shanjie Xu, Qi Da, Chun Guo (2023, xu2023even-mansour-tosc) - Chosen-Key Secure Even-Mansour Cipher from a Single Permutation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, PRINCE, slide, xu2023even-mansour-tosc]
---

# 论文复现指南：Chosen-Key Secure Even-Mansour Cipher from a Single Permutation（2023）

## 1. 论文信息与边界声明
- **论文**：Shanjie Xu, Qi Da, Chun Guo, *"Chosen-Key Secure Even-Mansour Cipher from a Single Permutation"*（ToSC 2023(1)，2023；库内 slug `xu2023even-mansour-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i1.244-287
- **关联算法**：`ascon`, `prince`｜分类：`slide`。
- **严格边界**：ToSC 2023 Single-Permutation Even-Mansour slide self-similarity audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves chosen-key indifferentiability bounds for single-permutation iterated Even-Mansour block ciphers and identifies minimal round-key schedules preventing slide/self-similarity attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_xu2023even_mansour_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.032s`（命令：`symagent repro-paper xu2023even-mansour-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `xu2023even-mansour-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Xu-Da-Guo Single-Permutation Even-Mansour: slide self-similarity audit & PRINCE roundtrip verified`
  - `metrics`: `{'slide_audit_verified': True, 'prince_rt': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper xu2023even-mansour-tosc
symagent repro-paper xu2023even-mansour-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
