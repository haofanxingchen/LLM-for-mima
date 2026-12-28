---
name: paper-yang2020zuc256-tosc
description: "Paper reproduction playbook for Jing Yang, Thomas Johansson, Alexander Maximov (2020, yang2020zuc256-tosc) - Differential and Related-Key Cryptanalysis of ZUC-256 Initialization"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ZUC-256, ZUC, 1.2-C, yang2020zuc256-tosc]
---

# 论文复现指南：Differential and Related-Key Cryptanalysis of ZUC-256 Initialization（2020）

## 1. 论文信息与边界声明
- **论文**：Jing Yang, Thomas Johansson, Alexander Maximov, *"Differential and Related-Key Cryptanalysis of ZUC-256 Initialization"*（IACR ToSC 2020(2)，2020；库内 slug `yang2020zuc256-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8621
- **关联算法**：`zuc-256`, `zuc`｜分类：`1.2-C`。
- **严格边界**：Measures 1-bit IV differential avalanche across ZUC-256 32-step initialization mode.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_yang2020zuc256_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper yang2020zuc256-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `yang2020zuc256-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ZUC-256 32-step initialization 1-bit IV avalanche diffusion verified`
  - `metrics`: `{'avalanche_bits_256': 115}`

## 4. 复现注意事项与易错陷阱
- ZUC-256 (5G 3GPP 256-bit) 采用 32 字节密钥、184-bit IV（23 字节拆为 17B + 8×6b）及修订版 7-bit 常量表 D256（不同 MAC 标签长度对应不同 D256 常量），初始化 32 拍后须丢弃首个工作模式输出字。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yang2020zuc256-tosc
symagent repro-paper yang2020zuc256-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
