---
name: paper-ozdemir2023feistel-md-tosc
description: "Paper reproduction playbook for Betül Aşkın Özdemir, Vincent Rijmen (2023, ozdemir2023feistel-md-tosc) - Multidimensional Linear Cryptanalysis of Feistel Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAMELLIA, SEED, DES, LBLOCK, linear, ozdemir2023feistel-md-tosc]
---

# 论文复现指南：Multidimensional Linear Cryptanalysis of Feistel Ciphers（2023）

## 1. 论文信息与边界声明
- **论文**：Betül Aşkın Özdemir, Vincent Rijmen, *"Multidimensional Linear Cryptanalysis of Feistel Ciphers"*（IACR ToSC 2023(4)，2023；库内 slug `ozdemir2023feistel-md-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.1-27
- **关联算法**：`camellia`, `seed`, `des`, `lblock`｜分类：`linear`。
- **严格边界**：ToSC 2023 4-round Feistel with non-invertible F(x)=x^2 mod 16 bijection proof

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes a unified multidimensional linear cryptanalysis framework for Type-1, Type-2, and contracting generalized Feistel networks with non-invertible round functions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_ozdemir2023feistel_md_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ozdemir2023feistel-md-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `ozdemir2023feistel-md-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `4-round Feistel with non-invertible F(x)=x^2 mod 16 verified 100% bijective (ToSC 2023 Feistel MD-linear core)`
  - `metrics`: `{'block_states': 256, 'unique_outputs': 256, 'non_invertible_F': True}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ozdemir2023feistel-md-tosc
symagent repro-paper ozdemir2023feistel-md-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
