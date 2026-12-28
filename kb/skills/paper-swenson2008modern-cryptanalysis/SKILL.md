---
name: paper-swenson2008modern-cryptanalysis
description: "Paper reproduction playbook for Christopher Swenson (2008, swenson2008modern-cryptanalysis) - Modern Cryptanalysis: Techniques for Advanced Code Breaking"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, textbook-cryptanalysis, swenson2008modern-cryptanalysis]
---

# 论文复现指南：Modern Cryptanalysis: Techniques for Advanced Code Breaking（2008）

## 1. 论文信息与边界声明
- **论文**：Christopher Swenson, *"Modern Cryptanalysis: Techniques for Advanced Code Breaking"*（Wiley (ISBN 978-0-470-13593-8)，2008；库内 slug `swenson2008modern-cryptanalysis`）。
- **原始链接**：https://www.wiley.com/en-us/Modern+Cryptanalysis-p-9780470135938
- **关联算法**：`skinny`｜分类：`textbook/cryptanalysis`。
- **严格边界**：End-to-end CP-SAT differential hull vs fresh-key empirical verification on 2-round SKINNY-64.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Hands-on cryptanalysis textbook walking through concrete differential and linear attacks, stream cipher correlations, and algebraic solving techniques with executable code.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_swenson2008modern_cryptanalysis`（确定性实时计算与自动断言核验）。
- **实测耗时**：`1.851s`（命令：`symagent repro-paper swenson2008modern-cryptanalysis`）。
- **实测核心指标**：
  - `skinny_2r_hull_prob_log2`: `-2.678072`
  - `empirical_prob_log2`: `-2.6163`
  - `z_score`: `28.252`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper swenson2008modern-cryptanalysis
symagent repro-paper swenson2008modern-cryptanalysis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
