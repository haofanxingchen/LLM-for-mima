---
name: paper-2025-diff-mitm-simon-piccolo
description: "Paper reproduction playbook for Improved Differential Meet-In-The-Middle Cryptanalysis on SIMON and Piccolo (Full Version) (2025, curated-2025-differential-mitm-simon-piccolo): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, differential-MITM, SIMON, Piccolo, MITM, CP-SAT, curated-2025-differential-mitm-simon-piccolo]
---

# 论文复现指南：SIMON 与 Piccolo 差分-中间相遇（Differential-MITM）基础组件联合验证（2025）

## 1. 论文信息与边界声明
- **论文**：Weiqing Deng, Jianing Zhang, Haoyang Wang, *"Improved Differential Meet-In-The-Middle Cryptanalysis on SIMON and Piccolo (Full Version)"*（ACISP 2025 / ePrint 2025/741, 2025；分类 `1.1-G`；库内 slug `curated-2025-differential-mitm-simon-piccolo`）。
- **原始链接**：https://eprint.iacr.org/2025/741
- **严格边界**：联合验证 SIMON32 5r 与 Piccolo 5r 差分特征，并在 16-bit 缩减压缩函数上实证 MITM 相对穷举超百倍加速；不含全轮差分-MITM 自动拼接。

## 2. 核心方法与建模要点
- **融合框架**：Differential-MITM（Bouraine / Hu 等）将高概率差分特征置于中段，把两端密文/明文局部解密与猜测重排为类似 MITM 的分治查表匹配，显著降低时间复杂度。
- **联合实测**：同步验证 SIMON32 5 轮 CP-SAT 差分（权值 `8.0`）、Piccolo 5 轮差分（`-21.0`），并在 16-bit 缩减 Davies–Meyer 构造上运行 `nextgen_primitives.mitm_preimage_md` 实证 MITM 查表相对穷举的 **110.33 倍**真实加速。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.165s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper curated-2025-differential-mitm-simon-piccolo`
- **simon32_5r_diff_weight**：`8.0`
- **piccolo_5r_diff_log2**：`-21.0`
- **mitm_16bit_speedup_factor**：`110.33`
- **mitm_16bit_preimage_verified**：`True`

## 4. 易错陷阱与方法边界
- 差分-MITM 的内存复杂度由中层查表规模决定，复杂度评估必须同时报告 Time / Data / Memory 三项。
- SIMON 按位与的差分条件与密钥无关性只在低轮严格成立，高轮需核验密钥相关过滤条件。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`reproduce_paper`
- 命令行：`symagent repro-paper curated-2025-differential-mitm-simon-piccolo --json`
- [simon_diff.py](file:///d:/毕设相关/symagent/src/symagent/analysis/simon_diff.py)
- [piccolo_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/piccolo_trail.py)
- [nextgen_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/nextgen_primitives.py)
