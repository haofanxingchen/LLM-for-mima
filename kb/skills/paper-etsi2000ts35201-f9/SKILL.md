---
name: paper-etsi2000ts35201-f9
description: "Paper reproduction playbook for 3GPP / ETSI SAGE (2000, etsi2000ts35201-f9) - 3GPP TS 35.201: Specification of the 3GPP Confidentiality and Integrity Algorithms f8 & f9"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KASUMI-F9, KASUMI, mac-telecom, etsi2000ts35201-f9]
---

# 论文复现指南：3GPP TS 35.201: Specification of the 3GPP Confidentiality and Integrity Algorithms f8 & f9（2000）

## 1. 论文信息与边界声明
- **论文**：3GPP / ETSI SAGE, *"3GPP TS 35.201: Specification of the 3GPP Confidentiality and Integrity Algorithms f8 & f9"*（3GPP Technical Specification TS 35.201，2000；库内 slug `etsi2000ts35201-f9`）。
- **原始链接**：https://www.3gpp.org/ftp/Specs/archive/35_series/35.201/
- **关联算法**：`kasumi-f9`, `kasumi`｜分类：`mac-telecom`。
- **严格边界**：3GPP TS 35.201/35.203 UMTS KASUMI-f9 Test Set 1 f63bd72c exact KAT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Normative 3GPP UMTS specification defining the KASUMI-based confidentiality mode f8 and modified CBC-MAC with XOR-accumulator integrity algorithm f9 (verified against TS 35.203 Test Set 1 tag f63bd72c).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_etsi2000ts35201_f9`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper etsi2000ts35201-f9`）。
- **实测核心指标**：
  - `paper_slug`: `etsi2000ts35201-f9`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `3GPP TS 35.201 / TS 35.203 UMTS KASUMI-f9 bit-exact Test Set 1 official vector f63bd72c verified`
  - `metrics`: `{'ts35203_ts1_mac': 'f63bd72c', 'exact_match': True}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.201/35.203 UMTS KASUMI-f9 为双密钥修改 CBC-MAC 加异或累加器，受 64-bit 分组 2^32 生日界与 CRYPTO 2010 KASUMI 相关密钥攻击制约，4G/5G 已切换至 UIA2/EIA2/EIA3。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper etsi2000ts35201-f9
symagent repro-paper etsi2000ts35201-f9 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
