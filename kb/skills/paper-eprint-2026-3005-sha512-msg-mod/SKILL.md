---
name: paper-eprint-2026-3005-sha512-msg-mod
description: "Paper reproduction playbook for Time–Memory Tradeoffs for Message Modification in Step-Reduced SHA-512 (2026, eprint-2026-3005): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA-512, message-modification, collision, hash, differential, eprint-2026-3005]
---

# 论文复现指南：SHA-512 步缩减连续多步消息修改与差分扩散实测（2026）

## 1. 论文信息与边界声明
- **论文**：Sitong Yuan, Hongbo Yu, *"Time–Memory Tradeoffs for Message Modification in Step-Reduced SHA-512"*（ePrint 2026/3005, 2026；分类 `1.1-H`；库内 slug `eprint-2026-3005`）。
- **原始链接**：https://eprint.iacr.org/2026/3005
- **严格边界**：核验 SHA-512 与 hashlib 一致性并完成前 4 步（0..3）连续单步消息修改（同时全部命中目标状态）与 6 步差分采样；不含 30+ 步时空折中多步修改。

## 2. 核心方法与建模要点
- **单步与连续消息修改原理**：在 SHA-512 前 16 步中，第 $t$ 步的直接消息字 $W_t$ 仅进入 $T_1 = h + \Sigma_1(e) + \text{Ch}(e,f,g) + K_t + W_t$，不影响之前任何步（$0 \dots t-1$）。因此可按 $t=0,1,2,3$ 顺序依次反解 $W_t$ 使 $a_t$ 精确等于目标值，且后续步的修改绝不破坏前面已满足的条件。
- **复现验证**：通过 `sha2_diff.verify_against_hashlib('sha512', b'abc')` 确认与标准库逐比特一致，连续完成第 0、1、2、3 步消息修改并回放 8 步轨迹确认 4 个目标寄存器**同时全部命中**，并采样 6 步单字 MSB 差分平均汉明重量（`225.438` bits）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.01s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3005`
- **sha512_hashlib_aligned**：`True`
- **sequential_steps_ok**：`step_0=True`, `step_1=True`, `step_2=True`, `step_3=True`
- **all_4_targets_simultaneously_verified**：`True`
- **step6_diff_avg_hamming_weight**：`225.438`

## 4. 易错陷阱与方法边界
- 超过第 15 步后 $W_t$ 由非线性消息扩展公式决定，不能直接任意赋值，必须改用高级多步修改或时空折中表。
- 务必区分 64-bit 字模加（SHA-512）与 32-bit 字模加（SHA-256）的掩码与常量。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sha2_diff`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3005 --json`
- [sha2_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sha2_diff.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
