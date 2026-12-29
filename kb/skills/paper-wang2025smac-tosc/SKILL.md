---
name: paper-wang2025smac-tosc
description: "Paper reproduction playbook for Dachao Wang, Alexander Maximov, Patrik Ekdahl, Thomas Johansson (2025, wang2025smac-tosc) - A New Stand-Alone MAC Construct Called SMAC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-3G-UIA2, AES-CMAC, SNOW-V, mac-telecom, wang2025smac-tosc]
---

# 论文复现指南：A New Stand-Alone MAC Construct Called SMAC（2025）

## 1. 论文信息与边界声明
- **论文**：Dachao Wang, Alexander Maximov, Patrik Ekdahl, Thomas Johansson, *"A New Stand-Alone MAC Construct Called SMAC"*（ToSC 2025(1)，2025；库内 slug `wang2025smac-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.5-43
- **关联算法**：`snow-3g-uia2`, `aes-cmac`, `snow-v`｜分类：`mac-telecom`。
- **严格边界**：ToSC 2025 SMAC benchmark: 3GPP MACs, 6-HMAC equivalence & HMAC-SHA3-224/384

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes SMAC, a high-speed stand-alone 128/256-bit message authentication code inspired by AES-NI pipelining and cellular integrity MAC requirements, achieving >200 Gbps throughput with strong forgery security bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_wang2025smac_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.148s`（命令：`symagent repro-paper wang2025smac-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `wang2025smac-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2025 SMAC MAC benchmark context: 3GPP trilogy, 6-HMAC equivalence, & FIPS 202 HMAC-SHA3-224/384 verified`
  - `metrics`: `{'telecom_trilogy_ok': True, 'hmac_sha3_224_384_exact': True, 'kmac128_immune': True}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.215/35.218 SNOW 3G 128-UIA2 (LTE 128-EIA1 / 5G 128-NIA1) 使用 GF(2^64) 多项式求值 EVAL 与最终 OTP 掩码，32-bit 截断标签存在 2^-32 猜测下界且严禁重用 COUNT/FRESH。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2025smac-tosc
symagent repro-paper wang2025smac-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
