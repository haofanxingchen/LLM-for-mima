---
name: paper-wu2013lte-integrity-wisec
description: "Paper reproduction playbook for Teng Wu, Guang Gong (2013, wu2013lte-integrity-wisec) - The Weakness of Integrity Protection for LTE"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ZUC-EIA3, SNOW-3G, AES-CMAC, mac-telecom, wu2013lte-integrity-wisec]
---

# 论文复现指南：The Weakness of Integrity Protection for LTE（2013）

## 1. 论文信息与边界声明
- **论文**：Teng Wu, Guang Gong, *"The Weakness of Integrity Protection for LTE"*（ACM WiSec 2013，2013；库内 slug `wu2013lte-integrity-wisec`）。
- **原始链接**：https://doi.org/10.1145/2462096.2462110
- **关联算法**：`zuc-eia3`, `snow-3g`, `aes-cmac`｜分类：`mac-telecom`。
- **严格边界**：LTE 32-bit integrity MAC truncation & COUNT domain separation audit

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes the 32-bit MAC truncation, missing user-plane integrity protection, and birthday/forgery margins across LTE integrity algorithms 128-EIA1 (SNOW 3G), 128-EIA2 (AES-CMAC), and 128-EIA3 (ZUC).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_wu2013lte_integrity_wisec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper wu2013lte-integrity-wisec`）。
- **实测核心指标**：
  - `paper_slug`: `wu2013lte-integrity-wisec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `LTE 32-bit integrity MAC truncation (2^-32 forgery floor) & fresh COUNT domain separation verified across 16 frames`
  - `metrics`: `{'unique_tags': 16, 'mac_bits': 32, 'single_forgery_prob_log2': -32.0}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.221/35.223 128-EIA3 (5G 128-NIA3) 为逐比特泛哈希 MAC：同一 (COUNT, BEARER, DIRECTION) IV 下消息异或呈线性（T(m1⊕m2)=T(m1)⊕T(m2)⊕T(0)），且必须使用 ZUC v1.6 及严格唯一的 32-bit COUNT。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wu2013lte-integrity-wisec
symagent repro-paper wu2013lte-integrity-wisec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
