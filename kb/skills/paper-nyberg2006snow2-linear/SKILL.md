---
name: paper-nyberg2006snow2-linear
description: "Paper reproduction playbook for Kaisa Nyberg, Johan Wallén (2006, nyberg2006snow2-linear) - Linear Approximations of SNOW 2.0 and Fast Correlation Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-2, 1.2-B, nyberg2006snow2-linear]
---

# 论文复现指南：Linear Approximations of SNOW 2.0 and Fast Correlation Attacks（2006）

## 1. 论文信息与边界声明
- **论文**：Kaisa Nyberg, Johan Wallén, *"Linear Approximations of SNOW 2.0 and Fast Correlation Attacks"*（FSE 2006 / ePrint 2006/441，2006；库内 slug `nyberg2006snow2-linear`）。
- **原始链接**：https://eprint.iacr.org/2006/441
- **关联算法**：`snow-2`｜分类：`1.2-B`。
- **严格边界**：Audits SNOW 2.0 FSM AES S-box exact LAT linearity (NL=112, L=32) underlying the 2^-174 linear masking distinguisher.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Computes exact multi-word linear masking correlations across SNOW 2.0's modular addition and AES-based FSM, yielding the 2^174 distinguishing bound on SNOW 2.0-256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_nyberg2006snow2_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.061s`（命令：`symagent repro-paper nyberg2006snow2-linear`）。
- **实测核心指标**：
  - `fsm_sbox_nl`: `112`
  - `fsm_sbox_linearity`: `32`
  - `theoretical_snow2_distinguisher_log2`: `174.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SNOW 2.0 在 GF(2^32) 上迭代 16 级 LFSR（生成元 alpha 对应多字节乘法表）并通过含 AES S 盒的 2 寄存器 FSM 输出密钥流，区分线性掩码需计入 FSM 模加进位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper nyberg2006snow2-linear
symagent repro-paper nyberg2006snow2-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
