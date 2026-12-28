---
name: paper-eichlseder2019aegis-linear
description: "Paper reproduction playbook for Maria Eichlseder, Marcel Nageler, Robert Primas (2019, eichlseder2019aegis-linear) - Analyzing the Linear Keystream Biases in AEGIS and AEGIS-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS-256, AEGIS, aead-linear, eichlseder2019aegis-linear]
---

# 论文复现指南：Analyzing the Linear Keystream Biases in AEGIS and AEGIS-256（2019）

## 1. 论文信息与边界声明
- **论文**：Maria Eichlseder, Marcel Nageler, Robert Primas, *"Analyzing the Linear Keystream Biases in AEGIS and AEGIS-256"*（IACR ToSC 2019(2)，2019；库内 slug `eichlseder2019aegis-linear`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/7445
- **关联算法**：`aegis-256`, `aegis`｜分类：`aead-linear`。
- **严格边界**：AEGIS-256 AES-round diffusion and tag avalanche measurement.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_eichlseder2019aegis_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper eichlseder2019aegis-linear`）。
- **实测核心指标**：
  - `paper_slug`: `eichlseder2019aegis-linear`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AEGIS-256 1-step S0->S1 keystream delay, block-3 AES avalanche & tag diffusion verified`
  - `metrics`: `{'hd_b1': 0, 'hd_b2': 19, 'hd_b3': 46, 'tag_hd': 70}`

## 4. 复现注意事项与易错陷阱
- AEGIS-256 (RFC 10032) 维护 6×128-bit 状态（非 AEGIS-128L 的 8 状态），初始化循环 16 拍并支持 128-bit 与 256-bit 双标签，存在 2^178 级线性密流偏差但严禁重复使用 256-bit Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eichlseder2019aegis-linear
symagent repro-paper eichlseder2019aegis-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
