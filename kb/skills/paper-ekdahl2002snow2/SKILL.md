---
name: paper-ekdahl2002snow2
description: "Paper reproduction playbook for Patrik Ekdahl, Thomas Johansson (2002, ekdahl2002snow2) - A New Version of the Stream Cipher SNOW (SNOW 2.0)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-2, 1.2-K, ekdahl2002snow2]
---

# 论文复现指南：A New Version of the Stream Cipher SNOW (SNOW 2.0)（2002）

## 1. 论文信息与边界声明
- **论文**：Patrik Ekdahl, Thomas Johansson, *"A New Version of the Stream Cipher SNOW (SNOW 2.0)"*（SAC 2002 / ISO/IEC 18033-4，2002；库内 slug `ekdahl2002snow2`）。
- **原始链接**：https://doi.org/10.1007/3-540-36492-7_5
- **关联算法**：`snow-2`｜分类：`1.2-K`。
- **严格边界**：Verifies ISO/IEC 18033-4 SNOW 2.0 32-clock initialization and 1-bit IV avalanche across 256-bit keystream.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Defines the ISO/IEC 18033-4 standardized word-oriented stream cipher SNOW 2.0 combining a 16-stage GF(2^32) LFSR with an AES-S-box finite state machine.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_ekdahl2002snow2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper ekdahl2002snow2`）。
- **实测核心指标**：
  - `words_generated`: `8`
  - `iv_1bit_avalanche_256b`: `126`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SNOW 2.0 在 GF(2^32) 上迭代 16 级 LFSR（生成元 alpha 对应多字节乘法表）并通过含 AES S 盒的 2 寄存器 FSM 输出密钥流，区分线性掩码需计入 FSM 模加进位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ekdahl2002snow2
symagent repro-paper ekdahl2002snow2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
