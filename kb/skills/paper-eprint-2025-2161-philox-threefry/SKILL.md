---
name: paper-eprint-2025-2161-philox-threefry
description: "Paper reproduction playbook for Attacks and Remedies for Randomness in AI (and with AI): Cryptanalysis of PHILOX and THREEFRY (2025, eprint-2025-2161-philox-threefry): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ARX, Alzette, LEA, avalanche, PRNG, Philox, Threefry, eprint-2025-2161-philox-threefry]
---

# 论文复现指南：轻量 ARX 与 AI 随机数构造的低轮差分及扩散退化诊断（2025）

## 1. 论文信息与边界声明
- **论文**：Jens Alich, Thomas Eisenbarth, Hosein Hadipour, Stefan Kölbl, Gregor Leander, Felix Mächtle, Yevhen Perehuda, Shahram Rasoolzadeh, Jonas Sander, Cihangir Tezcan, *"Attacks and Remedies for Randomness in AI (and with AI): Cryptanalysis of PHILOX and THREEFRY"*（IACR ePrint 2025/2161, 2025；分类 `1.1-F`；库内 slug `eprint-2025-2161-philox-threefry`）。
- **原始链接**：https://eprint.iacr.org/2025/2161
- **严格边界**：在 ARX 构造（Alzette 4r、LEA 4r）与缩减轮扩散雪崩（2r vs 6r）上复现低轮 ARX 差分特征与扩散退化诊断；平台暂未内置 Philox/Threefry 源码。

## 2. 核心方法与建模要点
- **研究背景**：AI 框架常用的轻量计数型 PRNG（如 Philox、Threefry 等 ARX/乘加构造）追求低轮高吞吐，在缩减轮数下往往存在低权重 ARX 差分路径与未达完备雪崩的扩散退化窗口。
- **代理实证**：在平台内置的 ARX 原语（Alzette 4 轮、LEA 4 轮）上运行 `alzette_trail.search` 与 `arx_ciphers.search_lea` 求解并验证精确模加差分概率（`-9.0` 与 `-14.0`），并利用 `avalanche.evaluate_avalanche` 量化对比 2 轮（完备性 `0.25`）与 6 轮（完备性 `1.00`）的扩散相变。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.496s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2025-2161-philox-threefry`
- **alzette_4r_log2**：`-9.0`
- **alzette_4r_verified**：`True`
- **lea_4r_log2**：`-14.0`
- **lea_4r_verified**：`True`
- **diffusion_2r_completeness**：`0.25`
- **diffusion_6r_completeness**：`1.0`

## 4. 易错陷阱与方法边界
- 平台暂未内置 Philox/Threefry 的原生实现，本复现严格定位为同族 ARX 差分与雪崩诊断方法演示，绝不宣称对 Philox/Threefry 本体给出实测攻破。
- ARX 束搜索（beam search）返回的是可行上界特征，须用 Lipmaa–Moriai 精确公式独立核验每步模加概率。

## 5. 复现入口与关联文件
- Agent 工具：`evaluate_avalanche`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2025-2161-philox-threefry --json`
- [alzette_trail.py](file:///d:/毕设相关/symagent/src/symagent/analysis/alzette_trail.py)
- [arx_ciphers.py](file:///d:/毕设相关/symagent/src/symagent/analysis/arx_ciphers.py)
- [avalanche.py](file:///d:/毕设相关/symagent/src/symagent/analysis/avalanche.py)
