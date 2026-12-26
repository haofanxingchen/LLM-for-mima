---
name: paper-arxiv-2002-12439-offline-simon
description: "Paper reproduction playbook for Xavier Bonnetain, Akinori Hosoyamada, María Naya-Plasencia, Yu Sasaki, André Schrottenloher (2019, arxiv-2002-12439-offline-simon) - Quantum Attacks without Superposition Queries: the Offline Simon's Algorithm"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 1.1-K, arxiv-2002-12439-offline-simon]
---

# 论文复现指南：Quantum Attacks without Superposition Queries: the Offline Simon's Algorithm（2019）

## 1. 论文信息与边界声明
- **论文**：Xavier Bonnetain, Akinori Hosoyamada, María Naya-Plasencia, Yu Sasaki, André Schrottenloher, *"Quantum Attacks without Superposition Queries: the Offline Simon's Algorithm"*（ASIACRYPT 2019 / arXiv:2002.12439，2019，库内 slug `arxiv-2002-12439-offline-simon`，链接 `https://arxiv.org/abs/2002.12439`）。
- **分类与目标原语**：`1.1-K`（量子密码分析（Grover / Simon））｜涉及原语：`present`。
- **严格边界**：在 6-bit 周期函数上精确验证 Walsh–Hadamard 谱支撑集与隐藏周期 s 的正交性（0 违例），复现 Offline Simon 量子态复用核心定理。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：通过精确 T 门资源估算或小规模缩放构造上的精确 Walsh–Hadamard 周期恢复，复现量子攻击核心机制并严格区分经典仿真与真实量子硬件边界。
2. **摘要要点**：提出离线 Simon 算法（Offline Simon），消除对不切实际的在线量子叠加查询（Q2）的依赖， 在更贴近现实的经典在线查询 + 本地量子计算（Q1）模型下给出 Even-Mansour 与 FX 构造的非平凡时空权衡攻击。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper arxiv-2002-12439-offline-simon`，实测耗时 `0.001s`）：
  - `hidden_period_s`: `53`
  - `orthogonal_violation_count`: `0`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper arxiv-2002-12439-offline-simon
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
