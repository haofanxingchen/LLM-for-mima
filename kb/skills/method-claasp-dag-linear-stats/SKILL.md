---
name: method-claasp-dag-linear-stats
description: "CLAASP-style unified CipherDAG workflow: compile SPN, Feistel, and ARX DAGs into exact CP-SAT differential/linear characteristics, Autoguess minimal guess bases, and Avalanche/SAC/BIC statistical test batteries."
roles: lead, theorist, experimenter
tags: [CLAASP, CipherDAG, IR, linear, differential, ARX, Feistel, SPN, statistical-tests, SAC, BIC]
---

# 方法指南：CLAASP 范式统一 `CipherDAG` 多编译器与统计测试流水线

## 1. 适用范围与核心思想
- 借鉴 TII 开源框架 **CLAASP**（ePrint 2023/622），把密码算法一次描述为有向无环图（`INPUT` / `SBOX` / `XOR` / `ROTATE` / `LINEAR` / `MOD_ADD` / `OUTPUT`），再由单一图自动编译到 4 条独立分析后端：
  1. **CP-SAT 差分特征编译**（DDT + Lipmaa–Moriai 精确模加差分约束）。
  2. **CP-SAT 精确线性特征编译**（任意多扇出消费者掩码异或规则 + S 盒 LAT + 线性层转置 $M^T$ + Wallén/Schulte-Geers 精确逆向进位掩码自动机）。
  3. **Autoguess 最小猜测基求解**（自动提取对称/有向代数关系）。
  4. **统计雪崩/SAC/BIC/完备性测试**（直接执行 DAG 前向评估）。

## 2. 平台调用入口
- Agent 工具：`analyze_cipher_dag` 或 `run_advanced_primitive(primitive="dag_linear_and_stats", cipher="speck32")`
- 支持预设：`present`、`gift`、`rectangle`、`skinny`、`led`、`midori`、`prince`、`speck32`、`alzette`、`lblock-feistel`
- 源码：[cipher_ir.py](file:///d:/毕设相关/symagent/src/symagent/analysis/cipher_ir.py)

## 3. 严格边界与复核规则
- `MOD_ADD` 线性自动机已对 4-bit 全部 $16^3 = 4096$ 组掩码与精确动态规划 `add_linear_corr` 交叉验算 **0 误差**。
- DAG 线性与差分搜索报告的是单特征（characteristic）权值，不自动等价于完整线性壳/差分壳聚类，需要配合 hull/sampling 模块进一步验证。
