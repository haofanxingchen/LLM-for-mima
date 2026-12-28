---
name: paper-zhen2025-quantum-tpp-prf
description: "Paper reproduction playbook for Xiao-Fan Zhen, Zhen-Qiang Li, Jia-Cheng Fan, Su-Juan Qin, Fei Gao (2025, arxiv-2510-14475) - Offline dedicated quantum attacks on block cipher constructions based on two parallel permut..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-K, arxiv-2510-14475]
---

# 论文复现指南：Offline dedicated quantum attacks on block cipher constructions based on two parallel permutation-based pseudorandom functions（2025）

## 1. 论文信息与边界声明
- **论文**：Xiao-Fan Zhen, Zhen-Qiang Li, Jia-Cheng Fan, Su-Juan Qin, Fei Gao, *"Offline dedicated quantum attacks on block cipher constructions based on two parallel permutation-based pseudorandom functions"*（arXiv 2510.14475，2025；分类 `1.1-K`；库内 slug `arxiv-2510-14475`）。
- **原始链接**：https://arxiv.org/abs/2510.14475
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`present`。
- **严格边界**：在 6-bit Even–Mansour 上精确模拟离线 Simon 周期量子测量分布（零非正交质量）并恢复密钥；非真实量子硬件。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Quantum cryptanalysis is essential for evaluating the security of cryptographic systems against the threat of quantum computing. Recently, Shi {\it et al.} introduced a dedicated quantum attack on block cipher constructions based on XOR-type functions, which greatly reduces the required resources (including circuit depth, width, and the number of gates) compared to the parallel Grover-meets-Simon algorithm. Here, our contribution is in two aspects. On the one hand, we discover new cryptographic structures amenable to this attack: PolyMAC and constructions based on two parallel permutation-based pseudorandom functions (TPP-PRFs), including XopEM, SoEM22, SUMPIP, and DS-SoEM, thereby answering Shi {\it et al.}' s open question. On the other hand, for constructions based on TPP-PRFs, we break the obstacle that this attack relies on online query by constructing decoupled XOR-type functions, then propose an offline quantum attack on them. Compared to previous results, our offline attack exhibits significantly reduced query complexity. Specifically, the number of queries to the encryption oracle is reduced from $O(2^{(n+t)/2}\cdot (n-t))$ to $O(2^{t}\cdot (n-t))$ in the quantum query model, where $0<t<n$, $t$ is a truncation parameter, and $n$ is the input length of constructions. Further, we enable its implementation in the classical query model, optimizing both the classical query complexity and time complexity from $\tilde O(2^{2n/3})$ to $\tilde O(2^{(2n-t)/3})$ for $0<t \leq n/2$.
- **知识库审校注记**：arXiv 自动采集（published 2025-10-16，keyword=quantum implementation/resource evaluation/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_374_zhen2025_quantum_tpp_prf`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper arxiv-2510-14475`）。
- **实测核心指标**：
  - `simon_6bit_recovered`: `True`
  - `non_orthogonal_mass`: `0.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2510-14475
symagent repro-paper arxiv-2510-14475 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
