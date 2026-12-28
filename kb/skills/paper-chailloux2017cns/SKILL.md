---
name: paper-chailloux2017cns
description: "Paper reproduction playbook for André Chailloux, María Naya-Plasencia, André Schrottenloher (2017, chailloux2017cns) - An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, SHA512, BLAKE3, 2.3-H, chailloux2017cns]
---

# 论文复现指南：An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography（2017）

## 1. 论文信息与边界声明
- **论文**：André Chailloux, María Naya-Plasencia, André Schrottenloher, *"An Efficient Quantum Collision Search Algorithm and Implications on Symmetric Cryptography"*（ASIACRYPT 2017, LNCS 10625, pp. 211-240，2017；库内 slug `chailloux2017cns`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-70697-9_8
- **关联算法**：`sha256`, `sha512`, `blake3`｜分类：`2.3-H`。
- **严格边界**：Evaluates qRAM-free CNS O(2^{2n/5}) quantum collision time and O(2^{n/5}) classical memory tradeoffs for 256/512-bit hashes.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the CNS quantum collision algorithm achieving O(2^{2n/5}) time and O(2^{n/5}) classical memory with only O(n) qubits and zero qRAM, refuting the assumption that qRAM-free quantum computers cannot beat classical birthday bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_chailloux2017cns`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper chailloux2017cns`）。
- **实测核心指标**：
  - `sha256_cns_time_log2`: `102.4`
  - `sha256_cns_mem_log2`: `51.2`
  - `sha512_cns_time_log2`: `204.8`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chailloux2017cns
symagent repro-paper chailloux2017cns --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`
