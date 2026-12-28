---
name: paper-gilkolae2025-keccak-quantum-preimage
description: "Paper reproduction playbook for Ramin Rezvani Gilkolae (2025, arxiv-2512-14759) - Quantum Resource Analysis of Low-Round Keccak/SHA-3 Preimage Attack: From Classical 2^57.8 to Quantum 2^28.9 using Qiskit Modeling"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, 1.1-J, arxiv-2512-14759]
---

# 论文复现指南：Quantum Resource Analysis of Low-Round Keccak/SHA-3 Preimage Attack: From Classical 2^57.8 to Quantum 2^28.9 using Qiskit Modeling（2025）

## 1. 论文信息与边界声明
- **论文**：Ramin Rezvani Gilkolae, *"Quantum Resource Analysis of Low-Round Keccak/SHA-3 Preimage Attack: From Classical 2^57.8 to Quantum 2^28.9 using Qiskit Modeling"*（arXiv 2512.14759，2025；分类 `1.1-J`；库内 slug `arxiv-2512-14759`）。
- **原始链接**：https://arxiv.org/abs/2512.14759
- **研究领域与目标原语**：哈希原像、中间相遇与组合器分析（Preimage / MITM / Sponge / Combiner）｜关联算法：`sha3`。
- **严格边界**：精确核算 3 轮 Keccak 量子预言机含逆计算 Toffoli 门数（9,600）与 Grover 2^{57.8}→2^{28.9} 复杂度对比；非 Qiskit 真实量子硬件。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `哈希原像、中间相遇与组合器分析（Preimage / MITM / Sponge / Combiner）`，针对 `sha3` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：This paper presents a hardware-conscious analysis of the quantum acceleration of the classical 3-round Keccak-256 preimage attack using Grover's Algorithm. While the theoretical quantum speed-up from T_cl=2^{57.8} (classical) to T_qu = 2^{28.9} (quantum) is mathematically sound, the practical implementation overhead is so extreme that attacks remain wholly infeasible in both resource and runtime dimensions. Using Qiskit-based circuit synthesis, we derive that a 3-round Keccak quantum oracle requires: 9,600 Toffoli gates (with uncomputation for reversibility); 3,200 logical qubits (1,600 state + 1,600 auxiliary); 7.47 * 10^{13} total 2-qubit gates (full Grover search); 3.2 million physical qubits (with quantum error correction)PROHIBITIVE; 0.12 years (43 days) to 2,365+ years execution time, depending on machine assumptions. These barriers -- particularly the physical qubit requirements, circuit depth, and error accumulation -- render the quantum attack infeasible for any foreseeable quantum computer. Consequently, SHA-3 security is not threatened by quantum computers for preimage attacks. We emphasize the critical importance of hardware-aware complexity analysis in quantum cryptanalysis: the elegant asymptotic theory of Grover's Algorithm hides an engineering overhead so prohibitive that the quantum approach becomes infeasible from both resource and implementation perspectives.
- **知识库审校注记**：arXiv 自动采集（published 2025-12-15，keyword=hash+preimage/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_372_gilkolae2025_keccak_quantum_preimage`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper arxiv-2512-14759`）。
- **实测核心指标**：
  - `keccak_3r_oracle_toffolis_with_uncompute`: `9600`
  - `classical_preimage_log2`: `57.8`
  - `quantum_grover_log2`: `28.9`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **缩放截断比特与内存复杂度**：缩减比特（10–12 bit）MITM 或 XOR 组合器原像复现验证的是算法结构与复杂度曲线，放大到 256-bit 时内存表开销往往成为实际瓶颈。
- **Keccak / SHA-3 填充与 χ 层次数非对称**：SHA-3 使用 `01` 域分离后缀加 `10*1` 填充（区别于原版 Keccak）；5-bit χ 层正向次数 2、逆向次数 3，影响原像与碰撞的线性化自由度。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2512-14759
symagent repro-paper arxiv-2512-14759 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
