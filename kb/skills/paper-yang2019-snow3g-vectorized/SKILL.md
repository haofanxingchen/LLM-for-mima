---
name: paper-yang2019-snow3g-vectorized
description: "Paper reproduction playbook for Jing Yang, Thomas Johansson, Alexander Maximov (2019, yang2019snow3g-vectorized) - Vectorized Linear Approximations for Attacks on SNOW 3G"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-3G, 1.1-H, yang2019snow3g-vectorized]
---

# 论文复现指南：Vectorized Linear Approximations for Attacks on SNOW 3G（2019）

## 1. 论文信息与边界声明
- **论文**：Jing Yang, Thomas Johansson, Alexander Maximov, *"Vectorized Linear Approximations for Attacks on SNOW 3G"*（IACR ToSC 2019(4), pp. 249-271，2019；库内 slug `yang2019snow3g-vectorized`）。
- **原始链接**：https://doi.org/10.13154/tosc.v2019.i4.249-271
- **关联算法**：`snow-3g`｜分类：`1.1/H`。
- **严格边界**：严格边界：验证 3GPP TS 35.217 SNOW 3G 128-EEA1 官方密钥流向量与 Dickson 多项式 S2 盒（SQ）双射性及差分均匀度，不含 2^177 全状态相关恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces vectorized linear approximations across the SNOW 3G Finite State Machine (S1/S2 and modular additions), improving distinguishing and fast correlation attacks against full SNOW 3G.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_513_yang2019_snow3g`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.019s`（命令：`symagent repro-paper yang2019snow3g-vectorized`）。
- **实测核心指标**：
  - `snow3g_3gpp_eea1_kat_ok`: `True`
  - `sq_dickson_bijective`: `True`
  - `sq_du`: `8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SNOW 3G 的 S2 盒基于 GF(2^8)/(0x169) 上 Dickson 多项式 g_49(x)^0x25 且 MDS 矩阵按 [2,1,1,3] 排列，初始化 32 拍后须丢弃首个 FSM 密钥流时钟。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2019snow3g-vectorized
symagent repro-paper yang2019snow3g-vectorized --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
