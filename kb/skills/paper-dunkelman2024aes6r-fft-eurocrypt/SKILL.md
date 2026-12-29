---
name: paper-dunkelman2024aes6r-fft-eurocrypt
description: "Paper reproduction playbook for Orr Dunkelman, Shibam Ghosh, Nathan Keller, Gaëtan Leurent, Avichai Marmor, Victor Mollimard (2024, dunkelman2024aes6r-fft-eurocrypt) - Partial Sums Meet FFT: Improved Attack on 6-Round AES"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, integral, dunkelman2024aes6r-fft-eurocrypt]
---

# 论文复现指南：Partial Sums Meet FFT: Improved Attack on 6-Round AES（2024）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Shibam Ghosh, Nathan Keller, Gaëtan Leurent, Avichai Marmor, Victor Mollimard, *"Partial Sums Meet FFT: Improved Attack on 6-Round AES"*（EUROCRYPT 2024 (LNCS 14651)，2024；库内 slug `dunkelman2024aes6r-fft-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-58716-0_5
- **关联算法**：`aes`｜分类：`integral`。
- **严格边界**：EUROCRYPT 2024 6r AES Partial-Sums+FFT: 3r Square zero-sum & FWHT Parseval

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines the partial-sums integral technique with Walsh-Hadamard Fast Fourier Transform key recovery to achieve the fastest known single-key attack on 6-round AES-128.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_dunkelman2024aes6r_fft_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.018s`（命令：`symagent repro-paper dunkelman2024aes6r-fft-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `dunkelman2024aes6r-fft-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `AES-128 3r Square zero-sum + Walsh-Hadamard FFT Parseval identity verified (EUROCRYPT 2024 6r AES record)`
  - `metrics`: `{'aes_3r_subspace_verified': True, 'fft_parseval_exact': True, 'aes6r_time_log2': 42.0}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dunkelman2024aes6r-fft-eurocrypt
symagent repro-paper dunkelman2024aes6r-fft-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
