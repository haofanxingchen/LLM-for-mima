---
name: paper-grassl2016grover-aes
description: "Paper reproduction playbook for Markus Grassl, Brandon Langenberg, Martin Roetteler, Rainer Steinwandt (2016, grassl2016grover-aes) - Applying Grover's Algorithm to AES: Quantum Resource Estimates"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, 2.3-G, grassl2016grover-aes]
---

# 论文复现指南：Applying Grover's Algorithm to AES: Quantum Resource Estimates（2016）

## 1. 论文信息与边界声明
- **论文**：Markus Grassl, Brandon Langenberg, Martin Roetteler, Rainer Steinwandt, *"Applying Grover's Algorithm to AES: Quantum Resource Estimates"*（PQCrypto 2016, LNCS 9606, pp. 29-43，2016；库内 slug `grassl2016grover-aes`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-29360-8_3
- **关联算法**：`aes`｜分类：`2.3-G`。
- **严格边界**：Computes reversible Grover circuit T-gate & qubit resource scaling across AES-128, AES-192, and AES-256.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs the first full reversible quantum circuits for AES-128/192/256 Grover key search, quantifying logical qubits, Clifford+T gate counts, and T-depth for NIST post-quantum security category benchmarks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_grassl2016grover_aes`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper grassl2016grover-aes`）。
- **实测核心指标**：
  - `aes128_t_gates_log2`: `81.38`
  - `aes192_t_gates_log2`: `113.65`
  - `aes256_t_gates_log2`: `146.45`
  - `monotonic_key_scaling`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper grassl2016grover-aes
symagent repro-paper grassl2016grover-aes --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`
