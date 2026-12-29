---
name: paper-campbell1978ige
description: "Paper reproduction playbook for Carl M. Campbell Jr. (1978, campbell1978ige) - Design and Specification of Cryptographic Capabilities"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-IGE, DES, mode-cryptanalysis, campbell1978ige]
---

# 论文复现指南：Design and Specification of Cryptographic Capabilities（1978）

## 1. 论文信息与边界声明
- **论文**：Carl M. Campbell Jr., *"Design and Specification of Cryptographic Capabilities"*（IEEE Communications Society Magazine 16(6)，1978；库内 slug `campbell1978ige`）。
- **原始链接**：https://doi.org/10.1109/MCOM.1978.1089773
- **关联算法**：`aes-ige`, `des`｜分类：`mode-cryptanalysis`。
- **严格边界**：Campbell 1978 AES-IGE infinite garble error propagation verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the Infinite Garble Extension (IGE) block cipher mode of operation (C_i = E_K(P_i ^ C_{i-1}) ^ P_{i-1}) designed for bi-directional error propagation, later adopted in Telegram MTProto.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_campbell1978ige`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper campbell1978ige`）。
- **实测核心指标**：
  - `paper_slug`: `campbell1978ige`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Campbell 1978 AES-IGE bi-directional infinite garble propagation verified (1-bit C0 flip corrupts 4/4 blocks)`
  - `metrics`: `{'blocks_tested': 4, 'corrupted_blocks_after_1bit_flip': 4}`

## 4. 复现注意事项与易错陷阱
- Campbell 1978 / Telegram MTProto AES-IGE 使用 32B 双 IV (C0||P0)，单比特密文翻转引发后续全块乱码传播但依然线性可篡改且无法替代 AEAD（见 IEEE S&P 2022）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper campbell1978ige
symagent repro-paper campbell1978ige --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
