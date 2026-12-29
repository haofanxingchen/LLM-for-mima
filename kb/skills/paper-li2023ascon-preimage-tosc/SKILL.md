---
name: paper-li2023ascon-preimage-tosc
description: "Paper reproduction playbook for Huina Li, Le He, Shiyao Chen, Jian Guo, Weidong Qiu (2023, li2023ascon-preimage-tosc) - Automatic Preimage Attack Framework on Ascon Using a Linearize-and-Guess Approach"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-HASH256, ASCON-XOF128, ASCON, preimage, li2023ascon-preimage-tosc]
---

# 论文复现指南：Automatic Preimage Attack Framework on Ascon Using a Linearize-and-Guess Approach（2023）

## 1. 论文信息与边界声明
- **论文**：Huina Li, Le He, Shiyao Chen, Jian Guo, Weidong Qiu, *"Automatic Preimage Attack Framework on Ascon Using a Linearize-and-Guess Approach"*（ToSC 2023(3)，2023；库内 slug `li2023ascon-preimage-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i3.74-100
- **关联算法**：`ascon-hash256`, `ascon-xof128`, `ascon`｜分类：`preimage`。
- **严格边界**：ToSC 2023 Ascon linearize-and-guess chi-layer linearization & Ascon-Prf KAT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Automates linearize-and-guess algebraic preimage search over Ascon-p via MILP, improving 3- and 4-round preimage complexities for Ascon-Hash and Ascon-Xof.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_li2023ascon_preimage_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper li2023ascon-preimage-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `li2023ascon-preimage-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Li et al. Ascon linearize-and-guess: 4/5 chi outputs strictly linearized at (x1=0,x3=0) & Ascon-Prf exact vector verified`
  - `metrics`: `{'linearized_outputs': 4, 'ascon_prf_exact': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- NIST SP 800-232 §5.2 正式版 Ascon-XOF128 采用小端序与 IV 0x0000080000CC0003（输出长字段为 0），与 Ascon-Hash256 在初态即完全域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper li2023ascon-preimage-tosc
symagent repro-paper li2023ascon-preimage-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
