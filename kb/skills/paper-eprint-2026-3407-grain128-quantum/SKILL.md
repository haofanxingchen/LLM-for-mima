---
name: paper-eprint-2026-3407-grain128-quantum
description: "Paper reproduction playbook for Quantum Cryptanalysis on Grain-128 Stream Cipher (2026, eprint-2026-3407): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Grain-128, quantum, Grover, cube-attack, resource-estimation, eprint-2026-3407]
---

# 论文复现指南：Grain-128 流密码缩减轮立方检验与 Grover 量子搜索资源评估（2026）

## 1. 论文信息与边界声明
- **论文**：Avijit Maity, Ranjit Haldar, SK Hafizul Islam, Debasis Giri, Ambrish Awasthi, Sumanta Chakraborty, *"Quantum Cryptanalysis on Grain-128 Stream Cipher"*（ePrint 2026/3407, 2026；分类 `1.1-F`；库内 slug `eprint-2026-3407`）。
- **原始链接**：https://eprint.iacr.org/2026/3407
- **严格边界**：复现 Grain-128 36 轮缩减立方检验并给出 Grain-128 Grover 量子搜索查询/T 门/逻辑比特资源界；非门级可逆电路自动编译。

## 2. 核心方法与建模要点
- **经典与量子双视角**：Grain-128 采用 128-bit LFSR + 128-bit NFSR 混合结构。经典缩减轮分析可通过立方攻击检测初始化阶段代数次数上界；量子分析则以 Grover 密钥搜索为核心，需同时评估 oracle 查询次数 $\frac{\pi}{4} 2^{64}$、可逆 NFSR 电路 T-count 与逻辑量子比特宽度。
- **复现内容**：调用 `stream_cube.search_cube('grain-128', rounds=36)` 复核 36 轮缩减初始化立方性质，并调用 `advanced_primitives.estimate_quantum_resources` 给出 Grain-128 的 Grover 查询界（$2^{63.651}$）、T 门总开销（$2^{82.109}$）与逻辑比特数（385 qubits）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.173s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3407`
- **grain128_36r_cube_verified**：`True`
- **grain128_grover_queries_log2**：`63.651`
- **grain128_grover_t_count_log2**：`82.109`
- **grain128_logical_qubits**：`385`
- **grain128_quantum_speedup_log2**：`64.349`

## 4. 易错陷阱与方法边界
- 量子资源评估绝不能只报 $2^{64}$ 查询次数而隐去单次可逆 Grain-128 初始化电路的巨额 T-depth 与纠错开销。
- Grover 加速在 NIST 后量子安全等级框架下受限于最大电路深度 MAXDEPTH。

## 5. 复现入口与关联文件
- Agent 工具：`search_cube_attack`、`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3407 --json`
- [stream_cube.py](file:///d:/毕设相关/symagent/src/symagent/analysis/stream_cube.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
