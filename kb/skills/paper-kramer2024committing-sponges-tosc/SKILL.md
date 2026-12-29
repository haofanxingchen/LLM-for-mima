---
name: paper-kramer2024committing-sponges-tosc
description: "Paper reproduction playbook for Jörn Krämer, Patrick Struck, Maximilian Weishäupl (2024, kramer2024committing-sponges-tosc) - Committing AE from Sponges: Security Analysis of the NIST LWC Finalists"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, XOODYAK, PHOTON-BEETLE, SPARKLE, committing-ae, kramer2024committing-sponges-tosc]
---

# 论文复现指南：Committing AE from Sponges: Security Analysis of the NIST LWC Finalists（2024）

## 1. 论文信息与边界声明
- **论文**：Jörn Krämer, Patrick Struck, Maximilian Weishäupl, *"Committing AE from Sponges: Security Analysis of the NIST LWC Finalists"*（ToSC 2024(4)，2024；库内 slug `kramer2024committing-sponges-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i4.191-248
- **关联算法**：`ascon`, `xoodyak`, `photon-beetle`, `sparkle`｜分类：`committing-ae`。
- **严格边界**：ToSC 2024 Committing sponge AE: 15-mode sponge separation & Ascon-AEAD128

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates key- and context-committing security across sponge-based NIST LWC finalists (Ascon, Xoodyak, Elephant, Sparkle, PHOTON-Beetle), quantifying concrete collision bounds and generic fixes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_kramer2024committing_sponges_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.014s`（命令：`symagent repro-paper kramer2024committing-sponges-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `kramer2024committing-sponges-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Kramer-Struck-Weishaupl committing sponge AE: 15-mode sponge separation & Ascon-AEAD128 key-tag separation verified`
  - `metrics`: `{'sponge_modes_separated': 15, 'ascon_key_tag_distinct': True}`

## 4. 复现注意事项与易错陷阱
- PHOTON-Beetle-AEAD[128] 底层 PHOTON_256 为 8×8 半字节矩阵乘 GF(16) MDS（模 x^4+x+1），且空 AD/空明文时域分隔常量 c0=1、反馈函数 rho 与普通海绵吸收不同。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kramer2024committing-sponges-tosc
symagent repro-paper kramer2024committing-sponges-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
