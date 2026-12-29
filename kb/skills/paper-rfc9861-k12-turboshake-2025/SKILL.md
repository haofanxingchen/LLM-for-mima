---
name: paper-rfc9861-k12-turboshake-2025
description: "Paper reproduction playbook for Benoit Viguier, David Wong, Gilles Van Assche, Quynh Dang, Joan Daemen (2025, rfc9861-k12-turboshake-2025) - KangarooTwelve and TurboSHAKE (IRTF RFC 9861)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KANGAROOTWELVE, TURBOSHAKE, standard-xof, rfc9861-k12-turboshake-2025]
---

# 论文复现指南：KangarooTwelve and TurboSHAKE (IRTF RFC 9861)（2025）

## 1. 论文信息与边界声明
- **论文**：Benoit Viguier, David Wong, Gilles Van Assche, Quynh Dang, Joan Daemen, *"KangarooTwelve and TurboSHAKE (IRTF RFC 9861)"*（IRTF CFRG RFC 9861，2025；库内 slug `rfc9861-k12-turboshake-2025`）。
- **原始链接**：https://www.rfc-editor.org/rfc/rfc9861
- **关联算法**：`kangarootwelve`, `turboshake`｜分类：`standard-xof`。
- **严格边界**：逐比特核验 IRTF RFC 9861（2025 年 10 月正式版）TurboSHAKE128/256 与 KangarooTwelve 官方向量。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Final published IRTF CFRG specification defining 12-round Keccak-p[1600,12] extendable-output functions TurboSHAKE128/256 and tree-hashed KT128/KT256 (KangarooTwelve).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_rfc9861_k12_turboshake_2025`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper rfc9861-k12-turboshake-2025`）。
- **实测核心指标**：
  - `paper_slug`: `rfc9861-k12-turboshake-2025`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IRTF RFC 9861 (Oct 2025) TurboSHAKE128, TurboSHAKE256, and KangarooTwelve verified bit-exact`
  - `metrics`: `{'turboshake128_hex': '1e415f1c5983aff2169217277d17bb53', 'k12_hex': '1ac2d450fc3b4205d19da7bfca1b3751'}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper rfc9861-k12-turboshake-2025
symagent repro-paper rfc9861-k12-turboshake-2025 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
