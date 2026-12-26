---
name: paper-eprint-2026-3229-md5-preimage
description: "Paper reproduction playbook for A Practical Preimage Attack on the 31-Step MD5 Compression Function (2026, eprint-2026-3229): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, MD5, preimage, MITM, message-modification, Davies-Meyer, eprint-2026-3229]
---

# 论文复现指南：MD5 步缩减原像基础：标准对齐、4 步连续消息修改与 MITM 原像实证（2026）

## 1. 论文信息与边界声明
- **论文**：Tim Cotten, *"A Practical Preimage Attack on the 31-Step MD5 Compression Function"*（ePrint 2026/3229, 2026；分类 `1.2-J`；库内 slug `eprint-2026-3229`）。
- **原始链接**：https://eprint.iacr.org/2026/3229
- **严格边界**：核验 MD5 标准向量、完成 0..3 步连续消息修改，并在 16-bit 缩减 Davies–Meyer 压缩函数上实证真实 MITM 原像恢复（超 100 倍加速）；非 31 步完整 MD5 原像。

## 2. 核心方法与建模要点
- **原像攻击双支柱**：MD5 步缩减原像将消息字分块构造局部独立计算链（MITM / Splice-and-Cut），并在初始结构内结合消息修改确定性满足前段状态条件。
- **复现验证**：(1) 核验 `hash_diff.md5_digest(b'abc')` 精确对齐 RFC 1321；(2) 按步连续修改步 `0..3` 消息字使工作寄存器 $B_0..B_3$ 同时精准命中 4 个目标常量；(3) 在 16-bit 缩减 Davies–Meyer 压缩函数上运行 `mitm_preimage_md` 实证真实原像恢复（仅 594 次等价压缩，$2^{9.214}$ vs $2^{16}$ 穷举，实测加速 **110.33×**）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.003s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2026-3229`
- **md5_abc_aligned**：`True`
- **md5_steps_0_to_3_all_verified**：`True`
- **mitm_16bit_cost_log2**：`9.214`
- **mitm_16bit_speedup**：`110.33`

## 4. 易错陷阱与方法边界
- MD5 压缩函数单块原像与带标准 IV + 长度填充的完整 MD5 原像难度不同，前者不自动推出后者。
- MITM 原像查表内存占用为 $O(2^{d_F})$，报告总复杂度时需同时给出内存开销。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2026-3229 --json`
- [hash_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/hash_diff.py)
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
