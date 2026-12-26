---
name: paper-crypto2021-quantum-sha2-collision
description: "Paper reproduction playbook for Quantum Collision Attacks on Reduced SHA-256 and SHA-512 (2021, eprint-2021-292-quantum-sha2-collision): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA-256, SHA-512, quantum-collision, CNS, BHT, CRYPTO-2021, eprint-2021-292-quantum-sha2-collision]
---

# 论文复现指南：Hosoyamada–Sasaki 量子 SHA-256/SHA-512 碰撞资源界与步缩减差分扩散（2021）

## 1. 论文信息与边界声明
- **论文**：Akinori Hosoyamada, Yu Sasaki, *"Quantum Collision Attacks on Reduced SHA-256 and SHA-512"*（CRYPTO 2021 / ePrint 2021/292, 2021；分类 `1.1-H`；库内 slug `eprint-2021-292-quantum-sha2-collision`）。
- **原始链接**：https://eprint.iacr.org/2021/292
- **严格边界**：复现 SHA-256/SHA-512 6 步差分扩散实测与量子 CNS（2^102.4 / 2^204.8）及 BHT 碰撞查询资源界；不含 38/39 步量子差分电路编译。

## 2. 核心方法与建模要点
- **量子碰撞阈值跃迁**：在经典模型下，碰撞攻击只需优于生日界 $2^{n/2}$（SHA-256 为 $2^{128}$）；但在量子模型下，无 QRAM 的 CNS 算法即可达到 $2^{2n/5}$（SHA-256 为 $2^{102.4}$、SHA-512 为 $2^{204.8}$），带 QRAM 的 BHT 达 $2^{n/3}$（$2^{85.33}$）。利用量子振幅放大处理原本低于经典生日界的低概率差分轨迹，可将碰撞步数推进超越经典记录。
- **复现内容**：调用 `sha2_diff.sample_diff` 实测 SHA-256（`125.625`）与 SHA-512（`235.812`）6 步扩散重量，并用 `advanced_primitives.estimate_quantum_resources` 严格核算两者的 CNS/BHT 量子碰撞查询基线。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.014s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2021-292-quantum-sha2-collision`
- **sha256_6step_mean_hw**：`125.625`
- **sha512_6step_mean_hw**：`235.812`
- **sha256_cns_log2**：`102.4`
- **sha256_bht_log2**：`85.333`
- **sha512_cns_log2**：`204.8`

## 4. 易错陷阱与方法边界
- 比较量子碰撞攻击是否成立时，必须区分“无 QRAM（对标 CNS $2^{2n/5}$）”与“含 QRAM（对标 BHT $2^{n/3}$）”两种基线。
- Grover 振幅放大加速低概率差分路径时，若单次可逆检查电路过深，可能抵消查询次数优势。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sha2_diff`、`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2021-292-quantum-sha2-collision --json`
- [sha2_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sha2_diff.py)
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
