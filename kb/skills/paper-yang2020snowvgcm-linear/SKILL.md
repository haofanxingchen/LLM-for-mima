---
name: paper-yang2020snowvgcm-linear
description: "Paper reproduction playbook for Jing Yang, Thomas Johansson, Alexander Maximov (2020, yang2020snowvgcm-linear) - Vectorized Linear Approximations for Attacks on SNOW-V and SNOW-V-GCM"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-V-GCM, SNOW-V, aead-5g, yang2020snowvgcm-linear]
---

# 论文复现指南：Vectorized Linear Approximations for Attacks on SNOW-V and SNOW-V-GCM（2020）

## 1. 论文信息与边界声明
- **论文**：Jing Yang, Thomas Johansson, Alexander Maximov, *"Vectorized Linear Approximations for Attacks on SNOW-V and SNOW-V-GCM"*（IACR ToSC 2020(1)，2020；库内 slug `yang2020snowvgcm-linear`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8569
- **关联算法**：`snow-v-gcm`, `snow-v`｜分类：`aead-5g`。
- **严格边界**：SNOW-V-GCM 256-bit 5G/6G AEAD seal/open with AAD verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_yang2020snowvgcm_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper yang2020snowvgcm-linear`）。
- **实测核心指标**：
  - `paper_slug`: `yang2020snowvgcm-linear`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SNOW-V-GCM 5G/6G 256-bit AEAD seal/open with AAD verified`
  - `metrics`: `{'tag': '59a45d8ff9d7f45f198aef1dda3bede4'}`

## 4. 复现注意事项与易错陷阱
- SNOW-V-GCM (ToSC 2019 §4) 必须将 AEAD 域常量 B[0..7]=[0x6C41,0x7865,0x6B45,0x2064,0x694A,0x676E,0x6854,0x6D6F] 载入 LFSR-B 低半段，并以前两拍密流 z_0/z_1 分别充当 GHASH 密钥 H 与标签掩码 EndPad。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2020snowvgcm-linear
symagent repro-paper yang2020snowvgcm-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
