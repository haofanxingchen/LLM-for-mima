---
name: paper-hell2007grainv1
description: "Paper reproduction playbook for Martin Hell, Thomas Johansson, Willi Meier (2007, hell2007grainv1) - Grain: A Stream Cipher for Constrained Environments (eSTREAM Grain v1)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-V1, 1.2-K, hell2007grainv1]
---

# 论文复现指南：Grain: A Stream Cipher for Constrained Environments (eSTREAM Grain v1)（2007）

## 1. 论文信息与边界声明
- **论文**：Martin Hell, Thomas Johansson, Willi Meier, *"Grain: A Stream Cipher for Constrained Environments (eSTREAM Grain v1)"*（IJWMC 2007 / eSTREAM Hardware Final Portfolio，2007；库内 slug `hell2007grainv1`）。
- **原始链接**：https://doi.org/10.1504/IJWMC.2007.013798
- **关联算法**：`grain-v1`｜分类：`1.2-K`。
- **严格边界**：Verifies both official eSTREAM Grain v1 80-bit key / 64-bit IV test vectors bit-for-bit.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents Grain v1, an eSTREAM Profile 2 hardware winner built from an 80-bit LFSR, an 80-bit NFSR, and a degree-3 nonlinear filter with 160-clock initialization.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_hell2007grainv1`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper hell2007grainv1`）。
- **实测核心指标**：
  - `estream_vec1_ok`: `True`
  - `estream_vec2_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Grain v1 (eSTREAM 硬件胜出者) 同步迭代 80 位 LFSR 与 80 位 NFSR 并经 5 变量过滤函数 h(x) 输出，须执行 160 拍预热（输出反馈回 LFSR/NFSR）后才输出正式密钥流。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hell2007grainv1
symagent repro-paper hell2007grainv1 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
