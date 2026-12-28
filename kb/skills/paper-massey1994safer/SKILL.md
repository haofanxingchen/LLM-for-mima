---
name: paper-massey1994safer
description: "Paper reproduction playbook for James L. Massey (1994, massey1994safer) - SAFER K-64: A Byte-Oriented Block-Ciphering Algorithm"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SAFER, 1.1-K, massey1994safer]
---

# 论文复现指南：SAFER K-64: A Byte-Oriented Block-Ciphering Algorithm（1994）

## 1. 论文信息与边界声明
- **论文**：James L. Massey, *"SAFER K-64: A Byte-Oriented Block-Ciphering Algorithm"*（FSE 1993 / LNCS 809，1994；库内 slug `massey1994safer`）。
- **原始链接**：https://doi.org/10.1007/3-540-58108-1_1
- **关联算法**：`safer`｜分类：`1.1-K`。
- **严格边界**：Verifies Massey FSE 1993 official SAFER K-64 test vector (c8f29cdd87783ed9) and exact EXP/LOG bijectivity.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces SAFER K-64 featuring the Pseudo-Hadamard Transform (PHT) 3-stage butterfly diffusion network and 45^x/log_45(x) mod 257 nonlinear layers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_massey1994safer`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper massey1994safer`）。
- **实测核心指标**：
  - `massey_kat_ok`: `True`
  - `exp_log_bijective`: `True`
  - `roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SAFER K-64 交替使用模 257 指数盒 45^x 与对数盒 log_45(x) 搭配 2-PHT 扩散；注意 45^(x^128) = -45^x (mod 257) 导致 EXP 盒 XOR 差分均匀度高达 128，但字节级模加/异或混合抵消了简单差分。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper massey1994safer
symagent repro-paper massey1994safer --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
