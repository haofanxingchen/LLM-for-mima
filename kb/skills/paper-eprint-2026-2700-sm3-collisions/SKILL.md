---
name: paper-eprint-2026-2700-sm3-collisions
description: "Paper reproduction playbook for Practical Collisions for 22- and 23-Step SM3 (2026, eprint-2026-2700): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SM3, collision, message-modification, hash, GM/T-0004, eprint-2026-2700]
---

# 论文复现指南：SM3 步缩减碰撞分析基础：标准对齐、第 0 步精确消息修改与零扩散窗口（2026）

## 1. 论文信息与边界声明
- **论文**：Yuan, Cui, Yu, *"Practical Collisions for 22- and 23-Step SM3"*（ePrint 2026/2700, 2026；分类 `1.1-H`；库内 slug `eprint-2026-2700`）。
- **原始链接**：https://eprint.iacr.org/2026/2700
- **严格边界**：核验 SM3 官方测试向量、第 0 步精确消息修改及 W[12] 差分前 8 步零扩散轨迹；不含 22–23 步完整碰撞消息对搜索。

## 2. 核心方法与建模要点
- **SM3 压缩函数机制**：SM3 每步更新依赖 $W_j$ 与 $W'_j = W_j \oplus W_{j+4}$，其中前 16 步 $W_0 \dots W_{15}$ 为直接消息字。因此：(1) 调整 $W_4 = W_0 \oplus (A_{\text{target}} - (FF_0 + D + SS_2))$ 可使第 0 步寄存器 $A$ 以概率 1 精确命中任意目标值；(2) 仅对 $W_{12}$ 注入最高位差分时，前 8 步（$j=0\dots 7$，仅访问 $W_0\dots W_{11}$）状态差分严格为零。
- **复现验证**：核验 `hash_diff.sm3_digest(b'abc')` 精确匹配国密标准 GM/T 0004-2012 摘要，独立验证第 0 步精确消息修改（命中 `0x12345678`）及 `W[12]` 差分前 8 步全零扩散。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.001s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-2700`
- **sm3_abc_vector_aligned**：`True`
- **step0_msg_mod_target_a**：`0x12345678`
- **step0_msg_mod_actual_a**：`0x12345678`
- **step0_msg_mod_ok**：`True`
- **w12_msb_zero_diff_steps_0_to_7**：`8`

## 4. 易错陷阱与方法边界
- SM3 同时引用 $W_j$ 与 $W'_j = W_j \oplus W_{j+4}$，单步修改 $W_4$ 会影响第 0 步的 $TT_1$ 同时也在第 4 步影响 $TT_2$，多步修改需联立补偿。
- 压缩函数自由起始碰撞不等于带标准 IV 与填充的完整 SM3 碰撞。

## 5. 复现入口与关联文件
- Agent 工具：`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-2700 --json`
- [hash_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/hash_diff.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
