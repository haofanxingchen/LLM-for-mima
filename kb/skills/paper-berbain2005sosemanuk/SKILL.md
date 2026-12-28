---
name: paper-berbain2005sosemanuk
description: "Paper reproduction playbook for Côme Berbain, Olivier Billet, Anne Canteaut, Nicolas Courtois, Henri Gilbert, Louis Goubin, Aline Gouget, Louis Granboulan, Cédric Lauradoux, Marine Minier, Thomas Pornin, Hervé Sibert (2008, berbain2005sosemanuk) - SOSEMANUK, a Fast Software-Oriented Stream Cipher"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SOSEMANUK, stream-cipher-estream, berbain2005sosemanuk]
---

# 论文复现指南：SOSEMANUK, a Fast Software-Oriented Stream Cipher（2008）

## 1. 论文信息与边界声明
- **论文**：Côme Berbain, Olivier Billet, Anne Canteaut, Nicolas Courtois, Henri Gilbert, Louis Goubin, Aline Gouget, Louis Granboulan, Cédric Lauradoux, Marine Minier, Thomas Pornin, Hervé Sibert, *"SOSEMANUK, a Fast Software-Oriented Stream Cipher"*（New Stream Cipher Designs — The eSTREAM Finalists (LNCS 4986, pp. 98-118)，2008；库内 slug `berbain2005sosemanuk`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-68351-3_9
- **关联算法**：`sosemanuk`｜分类：`stream-cipher/estream`。
- **严格边界**：SOSEMANUK exact verification against eSTREAM official 32-byte KAT and GF(2^32) mul_a/div_a algebraic inverse check.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Final specification of eSTREAM Software Portfolio winner SOSEMANUK combining a Serpent-24 initialization, 10-word GF(2^32) LFSR, 2-word FSM, and Serpent S2 bitsliced output.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_berbain2005sosemanuk`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper berbain2005sosemanuk`）。
- **实测核心指标**：
  - `estream_32byte_kat_match`: `True`
  - `gf2_32_mul_div_alpha_inverse_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SOSEMANUK 结合 Serpent-24 密钥初始化、10 级 GF(2^32) LFSR 与 2 寄存器 FSM，并通过 Serpent S2 比特切片输出 4×32-bit 密钥流块。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper berbain2005sosemanuk
symagent repro-paper berbain2005sosemanuk --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
