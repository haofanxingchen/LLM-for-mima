---
name: paper-jang2026-llm-quantum-circuit
description: "Paper reproduction playbook for Kyungbae Jang, Hyunji Kim, Hwajeong Seo, Anupam Chattopadhyay (2026, eprint-2026-1446) - Quantum Circuit Optimization with LLMs under a Structured Guideline"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, XOODOO, 1.1-K, eprint-2026-1446]
---

# 论文复现指南：Quantum Circuit Optimization with LLMs under a Structured Guideline（2026）

## 1. 论文信息与边界声明
- **论文**：Kyungbae Jang, Hyunji Kim, Hwajeong Seo, Anupam Chattopadhyay, *"Quantum Circuit Optimization with LLMs under a Structured Guideline"*（ePrint 2026/1446，2026；分类 `1.1-K`；库内 slug `eprint-2026-1446`）。
- **原始链接**：https://eprint.iacr.org/2026/1446
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`xoodoo`。
- **严格边界**：构造 3-bit χ 层深度为 1（3 Toffoli, 6 量子比特）的可逆量子电路并穷举 8/8 真值表验证；不含大规模 LLM 自动合成流程。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `xoodoo` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The cost of quantum cryptanalysis is dominated by the quantum circuit of the target cipher. Estimating the quantum attack cost of a cipher thus requires building that circuit and measuring its qubit count, Toffoli count, and Toffoli depth. This is manual work that needs expert knowledge and must be redone for each cipher and each cost target. Large language models handle ordinary programming well, but their use in constructing quantum circuits for ciphers is still limited. In this work, we...
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-08-06，需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_381_jang2026_llm_quantum_circuit`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2026-1446`）。
- **实测核心指标**：
  - `qubits`: `6`
  - `toffoli_count`: `3`
  - `toffoli_depth`: `1`
  - `truth_table_exact_8_of_8`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **Xoodoo / Xoodyak 3-bit χ 层对称性**：Xoodoo 的 3-bit χ 层正逆向代数次数均为 2（不同于 Keccak 的 2/3 非对称），复现零和或条件立方攻击时须区分置换区分器与带密钥 AEAD 恢复。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1446
symagent repro-paper eprint-2026-1446 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
