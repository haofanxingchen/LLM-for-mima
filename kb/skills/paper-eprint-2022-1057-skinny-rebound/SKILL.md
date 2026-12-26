---
name: paper-eprint-2022-1057-skinny-rebound
description: "Paper reproduction playbook for Rebound Attacks on SKINNY Hashing with Automatic Tools (2022, eprint-2022-1057-skinny-rebound): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, rebound, Super-Sbox, MMO, truncated-differential, eprint-2022-1057-skinny-rebound]
---

# 论文复现指南：SKINNY 哈希模式自动化回弹分析：Super-Sbox 入站与 SK/RTK 截断对比（2022）

## 1. 论文信息与边界声明
- **论文**：Shun Li, Guozhen Liu, Phuong Pham, *"Rebound Attacks on SKINNY Hashing with Automatic Tools"*（NSS 2022 / ePrint 2022/1057, 2022；分类 `1.2-I`；库内 slug `eprint-2022-1057-skinny-rebound`）。
- **原始链接**：https://eprint.iacr.org/2022/1057
- **严格边界**：联合复现 SKINNY 4-nibble Super-Sbox Rebound 入站求解（dof=2^25, fixed0=2048）与 6 轮 SK/RTK 截断差分对比；不含 SKINNY-128 MMO 17/19 轮完整碰撞。

## 2. 核心方法与建模要点
- **SKINNY 回弹优势**：SKINNY 的非 MDS 二进制 MixColumns 分支数仅为 2，且半状态 Tweakey 注入带来丰富入站抵消自由度，使其在 MMO 哈希模式下可通过自动化 MILP/CP 模型构造长入站回弹路径。
- **复现结果**：(1) 在 SKINNY 4-nibble 列上运行 `solve_super_sbox_inbound('skinny')`，获得 `dof = 2^25` 与固定零密钥 `2048` 组验证解；(2) 用 `truncated_diff_search('skinny', 6)` 对比单密钥（`16` 活跃单元）与允许 2 次 Tweakey 抵消的相关密钥（仅 `1` 活跃单元）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.256s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2022-1057-skinny-rebound`
- **skinny_super_sbox_dof_log2**：`25.0`
- **skinny_super_sbox_fixed0**：`2048`
- **skinny_6r_sk_active_cells**：`16`
- **skinny_6r_rtk_active_cells**：`1`

## 4. 易错陷阱与方法边界
- SKINNY-128-256 / 384 MMO 哈希模式将消息放入 Tweakey 而链值放入明文，自由起始碰撞（free-start）与标准固定 IV 碰撞的自由度截然不同。
- 截断差分单元路径需进一步配合具体值级入站求解验证无 S 盒冲突。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2022-1057-skinny-rebound --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
