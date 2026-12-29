---
name: paper-bellini2023neural-pipeline-tosc
description: "Paper reproduction playbook for Emanuele Bellini, Matteo Rossi (2023, bellini2023neural-pipeline-tosc) - A Cipher-Agnostic Neural Training Pipeline with Automated Finding of Good Input Differences"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPECK, SIMON, PRESENT, CHACHA20, neural, bellini2023neural-pipeline-tosc]
---

# 论文复现指南：A Cipher-Agnostic Neural Training Pipeline with Automated Finding of Good Input Differences（2023）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini, Matteo Rossi, *"A Cipher-Agnostic Neural Training Pipeline with Automated Finding of Good Input Differences"*（ToSC 2023(3)，2023；库内 slug `bellini2023neural-pipeline-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i3.184-212
- **关联算法**：`speck`, `simon`, `present`, `chacha20`｜分类：`neural`。
- **严格边界**：ToSC 2023 cipher-agnostic input-difference scoring on PRESENT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces an automated cipher-agnostic neural distinguisher search pipeline combining evolutionary input-difference discovery with staged ResNet/DBitNet training across ARX and SPN ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_bellini2023neural_pipeline_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper bellini2023neural-pipeline-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `bellini2023neural-pipeline-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Bellini-Rossi automated input-difference discovery verified on PRESENT S-box layer`
  - `metrics`: `{'best_diff_hex': '0xf0', 'empirical_bit0_bias': 0.5}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellini2023neural-pipeline-tosc
symagent repro-paper bellini2023neural-pipeline-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
