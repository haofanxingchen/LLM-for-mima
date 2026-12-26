---
name: paper-eprint-2024-1221-quantum-hight-lea
description: "Paper reproduction playbook for Depth Optimized Quantum Circuits for HIGHT and LEA (2024, eprint-2024-1221): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, HIGHT, LEA, quantum, Grover, ARX, resource-estimation, eprint-2024-1221]
---

# 论文复现指南：HIGHT 与 LEA 轻量 ARX 经典差分特征及 Grover 量子资源对比（2024）

## 1. 论文信息与边界声明
- **论文**：Kyungbae Jang, Yujin Oh, Minwoo Lee, Dukyoung Kim, Hwajeong Seo, *"Depth Optimized Quantum Circuits for HIGHT and LEA"*（ePrint 2024/1221, 2024；分类 `1.1-K`；库内 slug `eprint-2024-1221`）。
- **原始链接**：https://eprint.iacr.org/2024/1221
- **严格边界**：验证 HIGHT 4r 与 LEA 4r 经典差分特征并对比 HIGHT-128 与 LEA-128 的 Grover 量子电路资源界；不含 Qiskit/Tweedledum 门级深度综合。

## 2. 核心方法与建模要点
- **ARX 量子电路成本**：HIGHT（64-bit 分组, 8-bit 模加）与 LEA（128-bit 分组, 32-bit 模加）的量子电路深度主要由可逆量子加法器（Cuccaro/CDKM/Draper）的 Toffoli/T 门数决定。
- **复现对比**：验证 HIGHT 4 轮 BitTrail 活跃比特（`12`）与 LEA 4 轮 ARX 差分概率（`-14.0`），并调用 `advanced_primitives.estimate_quantum_resources` 对比两者在 128-bit 密钥下的 Grover 总 T-count 资源界（HIGHT-128 `$2^{80.617}$` vs LEA-128 `$2^{81.747}$`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`4.036s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-1221`
- **hight_4r_active_bits**：`12`
- **lea_4r_diff_log2**：`-14.0`
- **hight128_grover_t_log2**：`80.617`
- **lea128_grover_t_log2**：`81.747`

## 4. 易错陷阱与方法边界
- Grover 量子攻击实际可行性由 `T-depth × qubits`（DW-cost）约束，单看总门数会低估低深度并行电路所需的辅助量子比特数。
- 需明确区分量子资源估算模型与已编译物理量子电路实现。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-1221 --json`
- [arx_trails.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx_trails.py)
- [arx_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx_ciphers.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
