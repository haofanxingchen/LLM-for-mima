---
name: paper-etsi2006ts35215-uia2
description: "Paper reproduction playbook for 3GPP / ETSI SAGE (2006, etsi2006ts35215-uia2) - 3GPP TS 35.215: Specification of the 3GPP Confidentiality and Integrity Algorithms UEA2 & UIA2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-3G-UIA2, SNOW-3G, mac-telecom, etsi2006ts35215-uia2]
---

# 论文复现指南：3GPP TS 35.215: Specification of the 3GPP Confidentiality and Integrity Algorithms UEA2 & UIA2（2006）

## 1. 论文信息与边界声明
- **论文**：3GPP / ETSI SAGE, *"3GPP TS 35.215: Specification of the 3GPP Confidentiality and Integrity Algorithms UEA2 & UIA2"*（3GPP Technical Specification TS 35.215，2006；库内 slug `etsi2006ts35215-uia2`）。
- **原始链接**：https://www.3gpp.org/ftp/Specs/archive/35_series/35.215/
- **关联算法**：`snow-3g-uia2`, `snow-3g`｜分类：`mac-telecom`。
- **严格边界**：3GPP TS 35.215 SNOW 3G 128-UIA2 GF(2^64) EVAL MAC verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Normative 3GPP specification of the SNOW 3G-based cellular confidentiality algorithm UEA2 and GF(2^64) polynomial-evaluation integrity MAC 128-UIA2 (LTE 128-EIA1 / 5G 128-NIA1) with TS 35.218 test vectors.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_etsi2006ts35215_uia2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper etsi2006ts35215-uia2`）。
- **实测核心指标**：
  - `paper_slug`: `etsi2006ts35215-uia2`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `3GPP TS 35.215 SNOW 3G 128-UIA2 GF(2^64) EVAL MAC & COUNT domain separation verified`
  - `metrics`: `{'uia2_tag_hex': '2bce1820', 'count_increment_tag_hex': '841a0f60', 'tag_bits': 32}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.215/35.218 SNOW 3G 128-UIA2 (LTE 128-EIA1 / 5G 128-NIA1) 使用 GF(2^64) 多项式求值 EVAL 与最终 OTP 掩码，32-bit 截断标签存在 2^-32 猜测下界且严禁重用 COUNT/FRESH。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper etsi2006ts35215-uia2
symagent repro-paper etsi2006ts35215-uia2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
