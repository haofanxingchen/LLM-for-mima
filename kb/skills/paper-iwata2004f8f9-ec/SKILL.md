---
name: paper-iwata2004f8f9-ec
description: "Paper reproduction playbook for Tetsu Iwata, Tadayoshi Kohno (2004, iwata2004f8f9-ec) - New Security Proofs for the 3GPP Confidentiality and Integrity Algorithms"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KASUMI-F9, KASUMI, mac-telecom, iwata2004f8f9-ec]
---

# 论文复现指南：New Security Proofs for the 3GPP Confidentiality and Integrity Algorithms（2004）

## 1. 论文信息与边界声明
- **论文**：Tetsu Iwata, Tadayoshi Kohno, *"New Security Proofs for the 3GPP Confidentiality and Integrity Algorithms"*（EUROCRYPT 2004，2004；库内 slug `iwata2004f8f9-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-24654-2_5
- **关联算法**：`kasumi-f9`, `kasumi`｜分类：`mac-telecom`。
- **严格边界**：EUROCRYPT 2004 Iwata-Kohno f9 direction & key-modifier separation check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Provides provable security bounds for 3GPP UMTS f8 and f9 modes under PRP/PRF assumptions on KASUMI and identifies subtle multi-key key-modifier weaknesses in original f9 security arguments.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_iwata2004f8f9_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper iwata2004f8f9-ec`）。
- **实测核心指标**：
  - `paper_slug`: `iwata2004f8f9-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `EUROCRYPT 2004 Iwata-Kohno 3GPP f9 direction-bit & KM=0xAA..AA key-modifier separation verified`
  - `metrics`: `{'dir0_tag': '961e091d', 'dir1_tag': 'f2247dab', 'km_xor_distinct': True}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.201/35.203 UMTS KASUMI-f9 为双密钥修改 CBC-MAC 加异或累加器，受 64-bit 分组 2^32 生日界与 CRYPTO 2010 KASUMI 相关密钥攻击制约，4G/5G 已切换至 UIA2/EIA2/EIA3。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper iwata2004f8f9-ec
symagent repro-paper iwata2004f8f9-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
