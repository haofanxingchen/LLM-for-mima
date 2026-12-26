---
name: method-autodiver-blind-bench
description: "AutoDiVer-style multi-key concrete differential trail realizability verifier and CryptanalysisBench-style 5-challenge isolated blind discovery benchmark."
roles: lead, experimenter
tags: [AutoDiVer, CryptanalysisBench, realizability, weak-key, blind-benchmark, verification, differential, division-property, CICO]
---

# 方法指南：`AutoDiVer` 多密钥可达性验证与 `CryptanalysisBench` 盲测发现基准

## 1. 核心能力
1. **具体密钥可达性验证（AutoDiVer 范式，ePrint 2025/096）**：`verify_trail_realizability` 在 7 种 SPN 与 SPECK32 的真实缩减轮加密上对多组独立随机密钥采样明文对，报告实测概率/理论概率比、每密钥命中分布与泊松离散指数（`Var/Mean > 2.5` 时发出弱密钥依赖预警）。
2. **隔离真值盲测发现基准（CryptanalysisBench 范式）**：`run_blind_discovery_benchmark` 运行 5 项隐藏真值的端到端挑战（PRESENT 3r 差分+可达性、SPECK32 2r DAG 线性、PRESENT 3r 比特级可分性、随机仿射扰动 4-bit S 盒家族识别、Poseidon $\mathbb{F}_{257}$ CICO 原像恢复），由独立闭包逐点复核输出分数。

## 2. 平台调用入口
- CLI：`symagent blind-bench --seed 2026 --json`
- Web API：`GET /api/blind-bench?seed=2026`
- Agent 工具：`run_advanced_primitive(primitive="trail_realizability", cipher="present")` / `run_advanced_primitive(primitive="blind_benchmark")`
- 源码：[blind_bench.py](file:///d:/毕设相关/symagent/src/symagent/analysis/blind_bench.py)

## 3. 严格边界
- 实证可达性抽样适用于概率 $p \ge 2^{-20}$ 的实用验证；更低概率或完整密钥条件符号提取需结合 SAT 密钥编排约束求解。
