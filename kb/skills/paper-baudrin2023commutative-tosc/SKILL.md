---
name: paper-baudrin2023commutative-tosc
description: "Paper reproduction playbook for Jules Baudrin, Patrick Felke, Gregor Leander, Patrick Neumann, Léo Perrin, Lukas Stennes (2023, baudrin2023commutative-tosc) - Commutative Cryptanalysis Made Practical"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, PRINCE, commutative-cryptanalysis, baudrin2023commutative-tosc]
---

# 论文复现指南：Commutative Cryptanalysis Made Practical（2023）

## 1. 论文信息与边界声明
- **论文**：Jules Baudrin, Patrick Felke, Gregor Leander, Patrick Neumann, Léo Perrin, Lukas Stennes, *"Commutative Cryptanalysis Made Practical"*（IACR ToSC 2023(4)，2023；库内 slug `baudrin2023commutative-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.299-329
- **关联算法**：`aes`, `present`, `prince`｜分类：`commutative-cryptanalysis`。
- **严格边界**：精确计算 AES S 盒对 dx=1 的交换子缺陷命中数（<=4），定量刻画差分均匀度上界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes linear and differential cryptanalysis through group-commutator symmetries, turning abstract commutative distinguishers into practical attacks on symmetric round functions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_baudrin2023commutative`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper baudrin2023commutative-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes_sbox_commutator_matches_dx1`: `4`
  - `strictly_bounded_by_du4`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper baudrin2023commutative-tosc
symagent repro-paper baudrin2023commutative-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
