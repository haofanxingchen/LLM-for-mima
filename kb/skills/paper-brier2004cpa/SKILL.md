---
name: paper-brier2004cpa
description: "Paper reproduction playbook for Eric Brier, Christophe Clavier, Francis Olivier (2004, brier2004cpa) - Correlation Power Analysis with a Leakage Model"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, 2.2-G, brier2004cpa]
---

# 论文复现指南：Correlation Power Analysis with a Leakage Model（2004）

## 1. 论文信息与边界声明
- **论文**：Eric Brier, Christophe Clavier, Francis Olivier, *"Correlation Power Analysis with a Leakage Model"*（CHES 2004, LNCS 3156, pp. 16-29，2004；库内 slug `brier2004cpa`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-28632-5_2
- **关联算法**：`aes`｜分类：`2.2-G`。
- **严格边界**：Live 120-trace noisy Hamming-Weight CPA recovering all 16/16 AES-128 key bytes via Pearson correlation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formulates Correlation Power Analysis (CPA) using Pearson correlation between measured power traces and Hamming-weight / Hamming-distance leakage models, drastically reducing trace requirements for AES/DES key recovery.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_brier2004cpa`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.225s`（命令：`symagent repro-paper brier2004cpa`）。
- **实测核心指标**：
  - `cipher`: `aes-128`
  - `method`: `cpa-hamming-weight-bco2004`
  - `num_traces`: `120`
  - `noise_sigma`: `1.2`
  - `snr_theoretical`: `1.389`
  - `secret_key_hex`: `8601ca9a34f15e1aaad39c869927e771`
  - `recovered_key_hex`: `8601ca9a34f15e1aaad39c869927e771`
  - `bytes_recovered`: `16`
  - `total_bytes`: `16`
  - `mean_best_correlation`: `0.7677`
  - `mean_second_correlation`: `0.329`
  - `verified`: `True`
  - `elapsed_seconds`: `0.225`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper brier2004cpa
symagent repro-paper brier2004cpa --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`
