---
name: paper-jaques2020aes-grover
description: "Paper reproduction playbook for Samuel Jaques, Michael Naehrig, Martin Roetteler, Fernando Virdia (2020, jaques2020aes-grover) - Implementing Grover Oracles for Quantum Key Search on AES and LowMC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, LOWMC, 2.3-G, jaques2020aes-grover]
---

# 论文复现指南：Implementing Grover Oracles for Quantum Key Search on AES and LowMC（2020）

## 1. 论文信息与边界声明
- **论文**：Samuel Jaques, Michael Naehrig, Martin Roetteler, Fernando Virdia, *"Implementing Grover Oracles for Quantum Key Search on AES and LowMC"*（EUROCRYPT 2020, LNCS 12106, pp. 280-310，2020；库内 slug `jaques2020aes-grover`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-45724-2_10
- **关联算法**：`aes`, `lowmc`｜分类：`2.3-G`。
- **严格边界**：Quantifies Zalka parallel Grover T-gate and DW-cost penalties under NIST MAXDEPTH=2^40, 2^64, and 2^96.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Optimizes AES and LowMC quantum Grover oracles in Q# and evaluates exact gate counts, qubits, and DW-cost under NIST MAXDEPTH constraints (2^40, 2^64, 2^96).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_jaques2020aes_grover`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper jaques2020aes-grover`）。
- **实测核心指标**：
  - `t_gates_maxdepth_40_log2`: `112.94`
  - `t_gates_maxdepth_64_log2`: `88.94`
  - `t_gates_maxdepth_96_log2`: `81.38`
  - `maxdepth_penalty_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper jaques2020aes-grover
symagent repro-paper jaques2020aes-grover --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`
