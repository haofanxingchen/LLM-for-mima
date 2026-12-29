---
name: paper-tezcan2025gpu-theory-practice-tosc
description: "Paper reproduction playbook for Cihangir Tezcan (2025, tezcan2025gpu-theory-practice-tosc) - Cryptanalysis: Theory Versus Practice: Correcting Cryptanalysis Results on Ascon, ChaCha, and Serpent Using GPUs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, CHACHA20, CHACHA8, SERPENT, empirical-audit, tezcan2025gpu-theory-practice-tosc]
---

# 论文复现指南：Cryptanalysis: Theory Versus Practice: Correcting Cryptanalysis Results on Ascon, ChaCha, and Serpent Using GPUs（2025）

## 1. 论文信息与边界声明
- **论文**：Cihangir Tezcan, *"Cryptanalysis: Theory Versus Practice: Correcting Cryptanalysis Results on Ascon, ChaCha, and Serpent Using GPUs"*（IACR ToSC 2025(3)，2025；库内 slug `tezcan2025gpu-theory-practice-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i3.729-754
- **关联算法**：`ascon`, `chacha20`, `chacha8`, `serpent`｜分类：`empirical-audit`。
- **严格边界**：以新鲜随机密钥双半复核 3 轮 ChaCha DL 并设 20 轮全轮对照，践行理论与实践严格校准纪律。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Uses massive GPU verification to experimentally audit claimed distinguishers on Ascon, ChaCha, and Serpent, uncovering independence-assumption pitfalls and reinforcing fresh-key empirical verification.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_tezcan2025gpu_theory_practice_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.041s`（命令：`symagent repro-paper tezcan2025gpu-theory-practice-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `tezcan2025gpu-theory-practice-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Fresh-key empirical differential-linear audit on reduced ChaCha verified against independence pitfalls`
  - `metrics`: `{'chacha_2r_confirmed_bits': 12, 'full_20r_blocks_distinct': True}`

## 4. 复现注意事项与易错陷阱
- ChaCha8（4 次双轮）是当前国际顶会 ARX 差分-线性 + 同步 PNB 密钥恢复的前沿靶标（已达 7.25/8 轮），在新鲜密钥复现实验时须确保两半拆分独立以排除固定密钥伪相关性。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tezcan2025gpu-theory-practice-tosc
symagent repro-paper tezcan2025gpu-theory-practice-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
