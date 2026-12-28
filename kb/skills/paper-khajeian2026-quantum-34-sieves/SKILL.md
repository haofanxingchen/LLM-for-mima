---
name: paper-khajeian2026-quantum-34-sieves
description: "Paper reproduction playbook for MohamadAli Khajeian (2026, eprint-2026-2895) - Concrete Quantum Circuit Implementations and Resource Estimates for the Quantum 3 and 4-Sieves"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.1-K, eprint-2026-2895]
---

# 论文复现指南：Concrete Quantum Circuit Implementations and Resource Estimates for the Quantum 3 and 4-Sieves（2026）

## 1. 论文信息与边界声明
- **论文**：MohamadAli Khajeian, *"Concrete Quantum Circuit Implementations and Resource Estimates for the Quantum 3 and 4-Sieves"*（ePrint 2026/2895，2026；分类 `1.1-K`；库内 slug `eprint-2026-2895`）。
- **原始链接**：https://eprint.iacr.org/2026/2895
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`aes`。
- **严格边界**：验证量子 3-Sieve 有符号对称平方内积谓词极化恒等式与三向量规约判据；属古典稀疏验证而非物理量子态模拟。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Chailloux and Loyer (2023) introduced quantum 3- and 4-sieve algorithms for the Shortest Vector Problem (SVP) with asymptotic analyses, but concrete circuit implementations remain unexplored. We present the first complete reversible circuits for both algorithms, designing inner-product predicates with signed symmetric squaring across three architectures (low-qubit, balanced, and low-depth). We validate these circuits using exact sparse state-vector simulations that match an independent...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-11-14，需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_382_khajeian2026_quantum_sieves`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-2895`）。
- **实测核心指标**：
  - `input_norms_sq`: `[6, 4, 3]`
  - `reduced_3sum_norm_sq`: `1`
  - `polarization_identity_exact`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-2895
symagent repro-paper eprint-2026-2895 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
