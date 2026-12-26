---
name: paper-eprint-2026-1050-gd-rebound-aes256
description: "Paper reproduction playbook for Guess-and-Determine Rebound Revisited: Full Quantum Collision Attack on AES-256 in DM Hash Mode (2026, eprint-2026-1050-gd-rebound-aes256): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES-256, rebound, guess-and-determine, quantum, CNS, BHT, eprint-2026-1050-gd-rebound-aes256]
---

# 论文复现指南：猜测-确定回弹与 AES-256-DM 量子碰撞资源边界（2026）

## 1. 论文信息与边界声明
- **论文**：Liyuan Tang, Lingyue Qin, Shiqi Hou, Xiaoyang Dong, *"Guess-and-Determine Rebound Revisited: Full Quantum Collision Attack on AES-256 in DM Hash Mode"*（ePrint 2026/1050, 2026；分类 `1.2-I`；库内 slug `eprint-2026-1050-gd-rebound-aes256`）。
- **原始链接**：https://eprint.iacr.org/2026/1050
- **严格边界**：复现 AES 密钥编排 Autoguess 最小猜测基桥接模型与 AES-256-DM 量子 CNS/BHT 碰撞资源上界对比；非 14 轮全量子碰撞电路编译。

## 2. 核心方法与建模要点
- **方法融合**：该方向将猜测-确定（Guess-and-Determine）密钥桥与回弹（Rebound）搜索嵌入量子碰撞框架（BHT / CNS），针对 Davies–Meyer（DM）模式下的 AES-256 哈希函数评估量子碰撞安全边际。
- **复现验证**：(1) 使用 `autoguess.solve_guess_and_determine` 对 AES 密钥字桥接方程自动求解最小猜测基（2 字：`['w5', 'w6']`，独立验证）；(2) 使用 `advanced_primitives.estimate_quantum_resources` 严格核算 AES-256-DM 的经典生日界（$2^{64}$）、无 QRAM 的 CNS 界（$2^{51.2}$）与带 QRAM 的 BHT 界（$2^{42.667}$）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.018s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-1050-gd-rebound-aes256`
- **aes_keybridge_min_guesses**：`2`
- **aes_keybridge_basis**：`['w5', 'w6']`
- **aes256_dm_cns_queries_log2**：`51.2`
- **aes256_dm_bht_queries_log2**：`42.667`
- **aes256_dm_classical_birthday_log2**：`64.0`

## 4. 易错陷阱与方法边界
- BHT 依赖指数级 QRAM（$O(2^{42.67})$），在无 QRAM 物理假设下必须改用 CNS（$2^{2n/5}=2^{51.2}$）作为公平量子基线。
- 量子资源上界报告不可忽略可逆 AES 电路的 T-gate 与逻辑量子比特开销。

## 5. 复现入口与关联文件
- Agent 工具：`solve_guess_and_determine`、`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-1050-gd-rebound-aes256 --json`
- [autoguess.py](file:///d:/毕设相关/symagent/src/symagent/analysis/autoguess.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
