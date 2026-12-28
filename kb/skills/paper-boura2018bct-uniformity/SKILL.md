---
name: paper-boura2018bct-uniformity
description: "Paper reproduction playbook for Christina Boura, Anne Canteaut (2018, boura2018bct-uniformity) - On the Boomerang Uniformity of Cryptographic S-Boxes (Exact Proof for Inversion beta=6)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, ARIA, CLEFIA, ZUC, 1.1-E, boura2018bct-uniformity]
---

# 论文复现指南：On the Boomerang Uniformity of Cryptographic S-Boxes (Exact Proof for Inversion beta=6)（2018）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Anne Canteaut, *"On the Boomerang Uniformity of Cryptographic S-Boxes (Exact Proof for Inversion beta=6)"*（IACR ToSC 2018(3)，2018；库内 slug `boura2018bct-uniformity`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/7357
- **关联算法**：`aes`, `sm4`, `aria`, `clefia`, `zuc`｜分类：`1.1-E`。
- **严格边界**：Proves exact BCT=6, FBCT=4, DLCT=16 across all 8 GF(2^8) inversion S-boxes in SymAgent.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_boura2018bct_uniformity`（确定性实时计算与自动断言核验）。
- **实测耗时**：`2.542s`（命令：`symagent repro-paper boura2018bct-uniformity`）。
- **实测核心指标**：
  - `paper_slug`: `boura2018bct-uniformity`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Exact beta=6 (BCT), FBU=4 (FBCT), DLU=16 (DLCT) proven across all 8 inversion 8-bit S-boxes`
  - `metrics`: `{'inversion_sboxes_verified': 8}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2018bct-uniformity
symagent repro-paper boura2018bct-uniformity --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
