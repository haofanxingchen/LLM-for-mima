---
name: paper-eprint-2024-288-generic-diff-kr
description: "Paper reproduction playbook for A generic algorithm for efficient key recovery in differential attacks – and its associated tool (2024, eprint-2024-288): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, key-recovery, differential, PRESENT, GIFT, SKINNY, automation, eprint-2024-288]
---

# 论文复现指南：通用差分密钥恢复自动拼接算法（PRESENT/GIFT/SKINNY）（2024）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Nicolas David, Patrick Derbez, Rachelle Heim Boissier, María Naya-Plasencia, *"A generic algorithm for efficient key recovery in differential attacks – and its associated tool"*（ePrint 2024/288, 2024；分类 `1.1-G`；库内 slug `eprint-2024-288`）。
- **原始链接**：https://eprint.iacr.org/2024/288
- **严格边界**：使用通用 SPN 密钥恢复拼接引擎在 PRESENT/GIFT/SKINNY 上自动生成 4+1 轮差分密钥恢复方案与复杂度核算；不含多轮前向+后向动态猜测树优化。

## 2. 核心方法与建模要点
- **核心流程**：给定 $r_d$ 轮最优差分区分器，自动化外接 $r_k$ 轮恢复层时需计算受活跃输出影响的末轮 S 盒集合、所需猜测的子密钥比特数 $g$、可提前淘汰无效密文对的过滤比特数 $f$，进而按标准公式核算数据、时间与内存复杂度。
- **跨算法实测**：调用 `key_recovery.plan_from_search` 在 PRESENT-80、GIFT-64/128 与 SKINNY-64/128 上自动完成 4+1 轮差分密钥恢复方案生成与复杂度收益核算。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`12.928s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-288`
- **present_5r**：`time_log2=13.0`, `data_log2=13.0`, `guessed_bits=28`, `gain=67.0`
- **gift_5r**：`time_log2=12.415`, `data_log2=12.415`, `guessed_bits=20`, `gain=115.585`
- **skinny_5r**：`time_log2=17.0`, `data_log2=17.0`, `guessed_bits=16`, `gain=111.0`

## 4. 易错陷阱与方法边界
- 猜测比特数仅按末轮活跃 S 盒统计时，若外接超过 1 轮需考虑跨轮密钥编排依赖（此时应结合 `autoguess` 建模密钥桥）。
- 数据复杂度超出 $2^{n}$ 码本上限时，即便时间低于 $2^k$ 也不构成有效攻击。

## 5. 复现入口与关联文件
- Agent 工具：`plan_key_recovery`、`estimate_attack_cost`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-288 --json`
- [key_recovery.py](file:///d:/毕设相关/symagent/src/symagent/analysis/key_recovery.py)
- [attack.py](file:///d:/毕设相关/symagent/src/symagent/attack.py)
