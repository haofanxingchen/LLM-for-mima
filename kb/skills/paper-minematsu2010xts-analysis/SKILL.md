---
name: paper-minematsu2010xts-analysis
description: "Paper reproduction playbook for Kazuhiko Minematsu (2009, minematsu2010xts-analysis) - Beyond-Birthday-Bound Security Based on Tweakable Block Cipher (XTS & Storage Modes)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM4-XTS, AES-XTS, 1.2-C, minematsu2010xts-analysis]
---

# 论文复现指南：Beyond-Birthday-Bound Security Based on Tweakable Block Cipher (XTS & Storage Modes)（2009）

## 1. 论文信息与边界声明
- **论文**：Kazuhiko Minematsu, *"Beyond-Birthday-Bound Security Based on Tweakable Block Cipher (XTS & Storage Modes)"*（FSE 2009 (LNCS 5665)，2009；库内 slug `minematsu2010xts-analysis`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-03317-9_19
- **关联算法**：`sm4-xts`, `aes-xts`｜分类：`1.2-C`。
- **严格边界**：Verifies SM4-XTS multi-block encryption and arbitrary-length Ciphertext Stealing (CTS) round-trip.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch22.py::repro_minematsu2010xts_analysis`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper minematsu2010xts-analysis`）。
- **实测核心指标**：
  - `paper_slug`: `minematsu2010xts-analysis`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SM4-XTS multi-block & non-aligned CTS (16/23/32/47B) verified`
  - `metrics`: `{'lengths_verified': [16, 23, 32, 47]}`

## 4. 复现注意事项与易错陷阱
- SM4-XTS (GB/T 17964 / IEEE P1619) 要求双独立密钥 K1||K2（32 字节）且仅提供机密性不提供完整性认证，非整块尾数据须按 CTS 密文窃取规则交换末两块掩码顺序。
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper minematsu2010xts-analysis
symagent repro-paper minematsu2010xts-analysis --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch22.py`、`src/symagent/analysis/paper_repro_suite.py`
