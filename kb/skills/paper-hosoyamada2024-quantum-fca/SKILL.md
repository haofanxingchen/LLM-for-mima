---
name: paper-hosoyamada2024-quantum-fca
description: "Paper reproduction playbook for Akinori Hosoyamada (2024, eprint-2024-894) - Quantum Algorithms for Fast Correlation Attacks on LFSR-Based Stream Ciphers"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128, 1.1-F, eprint-2024-894]
---

# 论文复现指南：Quantum Algorithms for Fast Correlation Attacks on LFSR-Based Stream Ciphers（2024）

## 1. 论文信息与边界声明
- **论文**：Akinori Hosoyamada, *"Quantum Algorithms for Fast Correlation Attacks on LFSR-Based Stream Ciphers"*（ePrint 2024/894，2024；分类 `1.1-F`；库内 slug `eprint-2024-894`）。
- **原始链接**：https://eprint.iacr.org/2024/894
- **研究领域与目标原语**：代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）｜关联算法：`grain-128`。
- **严格边界**：在 8-bit 含噪线性码（噪声 0.25）上以 FWHT 精确恢复隐藏掩码 0xA5 并计算对应量子 Hadamard 测量峰值概率；非量子硬件执行。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `代数攻击、立方攻击与流密码分析（Algebraic / XL / Cube / Superpoly / Correlation）`，针对 `grain-128` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：This paper presents quantum algorithms for fast correlation attacks, one of the most powerful techniques for cryptanalysis on LFSR-based stream ciphers in the classical setting. Typical fast correlation attacks recover a value related to the initial state of the underlying LFSR by solving a decoding problem on a binary linear code with the Fast Walsh-Hadamard Transform (FWHT). Applying the FWHT on a function in the classical setting is mathematically equivalent to applying the Hadamard transform on the corresponding state in quantum computation. While the classical FWHT on a function with $\ell$-bit inputs requires $O(\ell 2^\ell)$ operations, the Hadamard transform on $\ell$-qubit states requires only a parallel application of $O(\ell)$ basic gates. This difference leads to the exponential speed-up by some quantum algorithms, including Simon's period finding algorithm. Given these facts, the question naturally arises of whether a quantum speedup can also be achieved for fast correlations by replacing the classical FWHT with the quantum Hadamard transform. We show quantum algorithms achieving speed-up in such a way, introducing a new attack model in the Q2 setting. The new model endows adversaries with a quite strong power, but we demonstrate its feasibility by showing that certain members of the ChaCha and Salsa20 families will likely be secure in the new model. Our attack exploits the link between LFSRs' state update and multiplication in a fine field to apply Shor's algorithm for the discrete logarithm problem. We apply our attacks on SNOW 2.0, SNOW 3G, and Sosemanuk, observing a large speed-up from classical attacks.
- **知识库审校注记**：ePrint 搜索自动采集（2024-09-20，keyword=quantum+stream/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_340_hosoyamada2024_quantum_fca`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2024-894`）。
- **实测核心指标**：
  - `secret_mask`: `0xa5`
  - `fwht_recovered_peak`: `0xa5`
  - `quantum_measurement_peak_prob`: `0.1983`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **超多项式退化与缩放参数边界**：立方攻击中 BLR 线性检验须配合多组独立随机密钥验真以防常量 0 退化；代数（XL/Gröbner/CICO）与快速相关攻击在缩减规模上验证原理，外推至全尺寸须计入矩阵秩与内存指数爆炸。
- **Grain-128 / Grain-128AEAD 初始化时钟与认证截断**：Grain-128 需 256 轮初始化（Grain-128AEADv2 为 320 轮，且隔位抽取密钥流与认证位），动态立方与近碰撞复现须严格对齐抽头索引。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2024-894
symagent repro-paper eprint-2024-894 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
