---
name: method-formal-model-export
description: "Export any CipherDAG (SPN, Feistel, ARX) into four portable formal solver formats — DIMACS CNF (PySAT verified), SMT-LIB2 QF_BV (Z3 verified), CPLEX LP (MILP), and MiniZinc CP."
roles: lead, theorist, experimenter
tags: [CLAASP, CryptoSMT, TAGADA, DIMACS, CNF, SMT-LIB2, MILP, MiniZinc, PySAT, Z3, CipherDAG]
---

# 方法指南：统一 `CipherDAG` 多格式形式化模型编译（CNF / SMT2 / LP / MiniZinc）

## 1. 核心能力
- 从单一 `CipherDAG`（`present`, `gift`, `skinny`, `midori`, `led`, `prince`, `rectangle`, `speck32`, `alzette`, `lblock-feistel`）自动生成四种标准便携模型：
  1. **DIMACS CNF**：Quine–McCluskey 极小化 S 盒 DDT 子句 + Tseitin XOR + 精确 Lipmaa–Moriai 模加差分约束，内置 PySAT Glucose4 实时可满足性验证。
  2. **SMT-LIB2 (`QF_BV`)**：标准位向量约束与精确 Lipmaa–Moriai 位向量公式，内置 Z3 原生解析器实时验证。
  3. **CPLEX `.lp` (MILP)**：极小化 DDT 线性不等式与二元活跃变量目标，可直接喂给 HiGHS / Gurobi / SCIP。
  4. **MiniZinc `.mzn` (CP)**：TAGADA / CLAASP 风格 `table(...)` 约束模型。

## 2. 平台调用入口
- CLI：`symagent export-model speck32 --rounds 2 --out-dir data/exports --json`
- Agent 工具：`run_advanced_primitive(primitive="export_formal_models", cipher="present", params={"rounds": 2})`
- 源码：[model_exporter.py](file:///d:/毕设相关/symagent/src/symagent/analysis/model_exporter.py)
