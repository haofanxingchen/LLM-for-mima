---
name: paper-eprint-2014-305-grostl5-collision
description: "Paper reproduction playbook for Collision Attack on 5 Rounds of Grøstl (2014, eprint-2014-305-grostl5): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Grostl, PHOTON, LED, Super-Sbox, rebound, MDS, eprint-2014-305-grostl5]
---

# 论文复现指南：Grøstl 类 MDS 置换 Super-Sbox 回弹入站与 PHOTON 差分界（2014）

## 1. 论文信息与边界声明
- **论文**：Florian Mendel, Vincent Rijmen, Martin Schläffer, *"Collision Attack on 5 Rounds of Grøstl"*（FSE 2014 / ePrint 2014/305, 2014；分类 `1.2-I`；库内 slug `eprint-2014-305-grostl5`）。
- **原始链接**：https://eprint.iacr.org/2014/305
- **严格边界**：在 MDS 4-nibble Super-Sbox（LED）上实测 Rebound 入站匹配自由度，并在类 Grøstl MDS 置换 PHOTON 上验证 1/2 轮差分特征；非完整 5 轮 Grøstl-256 碰撞。

## 2. 核心方法与建模要点
- **核心机制**：Grøstl-256 与 PHOTON 均属于 AES-like MDS 置换，其碰撞攻击的核心是 2 轮 Super-Sbox Rebound 入站匹配（以 $O(1)$ 均摊代价产出大量满足 `1 -> 4 -> 4 -> 1` 截断模式的活跃列配对）外接低概率出站扩散。
- **复现内容**：调用 `advanced_primitives.solve_super_sbox_inbound('led')` 在 MDS Super-Sbox 上验证入站匹配自由度（$2^{21.0}$）与前向精确差分，同时在同源 MDS 置换 PHOTON 上用 `photon_trail.search` 证明 1 轮（`-2.0`, 1 活跃）与 2 轮（`-14.0`, 7 活跃）精确差分界。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`67.059s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2014-305-grostl5`
- **mds_super_sbox_paths**：`1`
- **mds_super_sbox_dof_log2**：`21.0`
- **photon_1r_diff_log2**：`-2.0`
- **photon_1r_active_sboxes**：`1`
- **photon_2r_diff_log2**：`-14.0`
- **photon_2r_active_sboxes**：`7`

## 4. 易错陷阱与方法边界
- Grøstl 双置换结构 $P(h \oplus m) \oplus Q(m) \oplus h$ 要求在出站末步同时抵消 $P$ 与 $Q$ 分支差分，不能只分析单分支置换。
- PHOTON 虽共享 MDS 结构但 S 盒为 4-bit，轮数与状态规模不可直接外推为 Grøstl-5 完整碰撞复杂度。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2014-305-grostl5 --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [photon_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/photon_trail.py)
