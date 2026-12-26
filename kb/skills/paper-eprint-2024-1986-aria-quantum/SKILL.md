---
name: paper-eprint-2024-1986-aria-quantum
description: "Paper reproduction playbook for Oh, Jang, Seo (2024, eprint-2024-1986-aria-quantum) - Quantum Resource Estimation and Grover Circuit Optimization for ARIA"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, ARIA, 1.1-K, eprint-2024-1986-aria-quantum]
---

# 论文复现指南：Quantum Resource Estimation and Grover Circuit Optimization for ARIA（2024）

## 1. 论文信息与边界声明
- **论文**：Oh, Jang, Seo, *"Quantum Resource Estimation and Grover Circuit Optimization for ARIA"*（ePrint 2024/1986，2024，库内 slug `eprint-2024-1986-aria-quantum`，链接 `https://eprint.iacr.org/2024/1986`）。
- **分类与目标原语**：`1.1-K`（量子密码分析（Grover / Simon））｜涉及原语：`aria`。
- **严格边界**：建立 ARIA-128/192/256 基于 Boyar-Peralta GF(2^8) 逆电路的 Grover T 门资源估算模型；非量子硬件执行。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：通过精确 T 门资源估算或小规模缩放构造上的精确 Walsh–Hadamard 周期恢复，复现量子攻击核心机制并严格区分经典仿真与真实量子硬件边界。
2. **摘要要点**：Implements depth- and qubit-optimized quantum circuits for ARIA-128/192/256 to evaluate concrete Grover key-search resource bounds against NIST post-quantum security levels.

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch3.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper eprint-2024-1986-aria-quantum`，实测耗时 `0.0s`）：
  - `aria_quantum_estimates`: `{"ARIA-128": {"rounds": 12, "t_gates_per_oracle": 43008, "grover_log2_t": 79.04}, "ARIA-192": {"rounds": 14, "t_gates_per_oracle": 50176,...`
  - `aria128_meets_nist_cat1`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper eprint-2024-1986-aria-quantum
```
- 关联文件：`src/symagent/analysis/paper_repro_batch3.py`、`src/symagent/analysis/paper_repro_suite.py`
