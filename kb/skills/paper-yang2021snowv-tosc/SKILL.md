---
name: paper-yang2021snowv-tosc
description: "Paper reproduction playbook for Jing Yang, Thomas Johansson, Alexander Maximov (2021, yang2021snowv-tosc) - Improved Guess-and-Determine and Distinguishing Attacks on SNOW-V"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-V, SNOW-V-GCM, stream-linear-gd, yang2021snowv-tosc]
---

# 论文复现指南：Improved Guess-and-Determine and Distinguishing Attacks on SNOW-V（2021）

## 1. 论文信息与边界声明
- **论文**：Jing Yang, Thomas Johansson, Alexander Maximov, *"Improved Guess-and-Determine and Distinguishing Attacks on SNOW-V"*（IACR ToSC 2021(3)，2021；库内 slug `yang2021snowv-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i3.54-83
- **关联算法**：`snow-v`, `snow-v-gcm`｜分类：`stream-linear-gd`。
- **严格边界**：实测 32-bit 模加第 1 比特进位线性偏差（理论 0.25）及完整 SNOW-V 密流单比特 IV 雪崩。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes the 5G-candidate stream cipher SNOW-V using improved guess-and-determine paths and linear approximations across its AES-round FSM and dual-LFSR state, refining security margins.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_yang2021snowv`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.004s`（命令：`symagent repro-paper yang2021snowv-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `snowv_1bit_iv_keystream_hd`: `138`
  - `mod32_bit1_carry_linear_bias`: `0.2563`

## 4. 复现注意事项与易错陷阱
- SNOW-V-GCM (ToSC 2019 §4) 必须将 AEAD 域常量 B[0..7]=[0x6C41,0x7865,0x6B45,0x2064,0x694A,0x676E,0x6854,0x6D6F] 载入 LFSR-B 低半段，并以前两拍密流 z_0/z_1 分别充当 GHASH 密钥 H 与标签掩码 EndPad。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2021snowv-tosc
symagent repro-paper yang2021snowv-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
