---
name: paper-ulgen2026-quantum-gfspx
description: "Paper reproduction playbook for Ibrahim Ulgen, Hasan Ozgur Cildiroglu, Oğuz Yayla (2026, arxiv-2605-27443) - Quantum Circuit Realization and Grover Cryptanalysis of the Hybrid ARX-SPN Cipher GFSPX"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-K, arxiv-2605-27443]
---

# 论文复现指南：Quantum Circuit Realization and Grover Cryptanalysis of the Hybrid ARX-SPN Cipher GFSPX（2026）

## 1. 论文信息与边界声明
- **论文**：Ibrahim Ulgen, Hasan Ozgur Cildiroglu, Oğuz Yayla, *"Quantum Circuit Realization and Grover Cryptanalysis of the Hybrid ARX-SPN Cipher GFSPX"*（arXiv 2605.27443，2026；分类 `1.1-K`；库内 slug `arxiv-2605-27443`）。
- **原始链接**：https://arxiv.org/abs/2605.27443
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`present`。
- **严格边界**：构造 GFSPX 类 4 分支混合 ARX-SPN 广义 Feistel 轮并验证原地可逆性（降低量子逆计算开销）及 128-bit Grover 界。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The security of classical symmetric-key primitives is fundamentally challenged by the emergence of quantum computing, necessitating a rigorous evaluation of their post-quantum resilience. This paper presents a comprehensive quantum circuit realization and Grover cryptanalysis of GFSPX, a lightweight block cipher featuring a 64-bit data block and a 128-bit secret key. GFSPX utilizes a unique hybrid architecture that integrates a 4-branch generalized Feistel structure with both Addition-Rotation-XOR (ARX) and Substitution-Permutation Network (SPN) components. Our quantum implementation optimizes resource distribution by exploiting the inherent reversibility of the Feistel network and employing a compact ripple-carry adder for the ARX layers. The proposed architecture achieves a qubit-optimized footprint of 209 qubits with a baseline quantum cost of 32,498 and a circuit depth of 7,617. To evaluate the cipher's resistance against quantum adversaries, we construct a parallelized Grover oracle using three plaintext-ciphertext pairs to eliminate spurious matches. Our analysis reveals that the total quantum cost of a key-recovery attack on GFSPX is $1.12 \times 2^{159}$ quantum gates. Although this cost falls below the NIST Level 1 security threshold of $2^{170}$, the hybrid ARX-SPN design demonstrates a higher quantum attack resistance among other lightweight designs. These findings provide critical insights into the balance between classical efficiency and quantum resilience in next-generation cryptographic designs for resource-constrained environments.
- **知识库审校注记**：arXiv 自动采集（published 2026-05-23，keyword=quantum implementation/resource evaluation/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_378_ulgen2026_quantum_gfspx`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper arxiv-2605-27443`）。
- **实测核心指标**：
  - `hybrid_gfn_in_place_reversible`: `True`
  - `grover_128_queries_log2`: `63.651`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2605-27443
symagent repro-paper arxiv-2605-27443 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
