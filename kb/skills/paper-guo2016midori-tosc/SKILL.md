---
name: paper-guo2016midori-tosc
description: "Paper reproduction playbook for Jian Guo, Jérémy Jean, Ivica Nikolić, Kexin Qiao, Yu Sasaki, Siang Meng Sim (2016, guo2016midori-tosc) - Invariant Subspace Attack Against Midori64 and The Resistance Criteria for S-box Designs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, MIDORI, MANTIS, CRAFT, nonlinear-invariant, guo2016midori-tosc]
---

# 论文复现指南：Invariant Subspace Attack Against Midori64 and The Resistance Criteria for S-box Designs（2016）

## 1. 论文信息与边界声明
- **论文**：Jian Guo, Jérémy Jean, Ivica Nikolić, Kexin Qiao, Yu Sasaki, Siang Meng Sim, *"Invariant Subspace Attack Against Midori64 and The Resistance Criteria for S-box Designs"*（IACR ToSC 2016(1)，2016；库内 slug `guo2016midori-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/532
- **关联算法**：`midori`, `mantis`, `craft`｜分类：`nonlinear-invariant`。
- **严格边界**：Live full-16-round MIDORI-64 quadratic invariant g=0x6696 (2^64 weak keys).

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_guo2016midori_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.597s`（命令：`symagent repro-paper guo2016midori-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `guo2016midori-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Live full-16-round MIDORI-64 weak-key invariant g=0x6696 verified (Pr=1.0, 2^64 weak keys)`
  - `metrics`: `{'g_mask': '0x6696', 'weak_key_bits': 64}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper guo2016midori-tosc
symagent repro-paper guo2016midori-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
