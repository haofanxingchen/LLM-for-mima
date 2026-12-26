---
name: paper-eprint-2026-2913-sha256-38step
description: "Paper reproduction playbook for A Collision for 38-Step SHA-256 (2026, eprint-2026-2913): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA-256, collision, message-modification, hash, modular-differential, eprint-2026-2913]
---

# 论文复现指南：SHA-256 步缩减碰撞分析基础：hashlib 对齐、4 步连续精确消息修改与 8 步扩散（2026）

## 1. 论文信息与边界声明
- **论文**：Omer Goldzweig, *"A Collision for 38-Step SHA-256"*（ePrint 2026/2913, 2026；分类 `1.1-H`；库内 slug `eprint-2026-2913`）。
- **原始链接**：https://eprint.iacr.org/2026/2913
- **严格边界**：核验 SHA-256 与 hashlib 一致性、0..3 步连续精确消息修改（4 个目标同时成立）及 8 步差分采样；不含 38 步完整碰撞消息对搜索。

## 2. 核心方法与建模要点
- **消息修改基石**：SHA-256 38 步碰撞搜索依赖前 16 步自由消息字 $W_0..W_{15}$ 确定性满足差分路径上的位条件。在步 $t \in [0, 15]$，直接调整 $W_t$ 即可使寄存器 $a_t$ 以概率 1 精确命中目标值且绝不干扰步 $0..t-1$。
- **复现验证**：验证纯 Python `sha2_diff.sha256_compress` 与标准 `hashlib.sha256` 逐比特一致；按顺序对步 `0, 1, 2, 3` 连续执行消息修改并独立回放确认全部 4 个目标寄存器值**同时保持成立**；采样 8 步单字 MSB 差分平均汉明重量（`126.812` bits）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.007s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-2913`
- **sha256_hashlib_aligned**：`True`
- **steps_0_to_3_all_targets_verified**：`True`
- **step8_diff_mean_hw**：`126.812`

## 4. 易错陷阱与方法边界
- 超过第 15 步后消息字受 $\sigma_0, \sigma_1$ 线性递推耦合，修改 $W_t$ 会向后并向前波及多步，必须改用高级多步修改或中性比特。
- SHA-256 压缩函数每步更新 $a$ 与 $e$ 两个活跃工作寄存器，碰撞路径条件需同时约束 $(a_t, e_t)$。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sha2_diff`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-2913 --json`
- [sha2_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sha2_diff.py)
