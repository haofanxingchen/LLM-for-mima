---
name: paper-etsi2011ts35221-eia3
description: "Paper reproduction playbook for 3GPP / ETSI SAGE (2011, etsi2011ts35221-eia3) - 3GPP TS 35.221: Specification of the 3GPP Confidentiality and Integrity Algorithms 128-EEA3 & 128-EIA3"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ZUC-EIA3, ZUC, mac-telecom, etsi2011ts35221-eia3]
---

# 论文复现指南：3GPP TS 35.221: Specification of the 3GPP Confidentiality and Integrity Algorithms 128-EEA3 & 128-EIA3（2011）

## 1. 论文信息与边界声明
- **论文**：3GPP / ETSI SAGE, *"3GPP TS 35.221: Specification of the 3GPP Confidentiality and Integrity Algorithms 128-EEA3 & 128-EIA3"*（3GPP Technical Specification TS 35.221，2011；库内 slug `etsi2011ts35221-eia3`）。
- **原始链接**：https://www.3gpp.org/ftp/Specs/archive/35_series/35.221/
- **关联算法**：`zuc-eia3`, `zuc`｜分类：`mac-telecom`。
- **严格边界**：3GPP TS 35.221 / TS 35.223 128-EIA3 (5G 128-NIA3) bit-exact KAT

## 2. 论文核心要点
- **核心摘要与技术贡献**：Normative 3GPP specification defining the ZUC-based 128-bit confidentiality algorithm 128-EEA3 and bit-oriented universal-hash integrity MAC 128-EIA3 (5G 128-NIA3), accompanied by TS 35.223 implementors' test vectors.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_etsi2011ts35221_eia3`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper etsi2011ts35221-eia3`）。
- **实测核心指标**：
  - `paper_slug`: `etsi2011ts35221-eia3`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `3GPP TS 35.221 / TS 35.223 128-EIA3 (5G 128-NIA3) bit-exact Test Set 1 c8a9595e verified`
  - `metrics`: `{'ts1_mac': 'c8a9595e', 'sample_5g_nia3': '7fba896f', 'iv_bytes': 16}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.221/35.223 128-EIA3 (5G 128-NIA3) 为逐比特泛哈希 MAC：同一 (COUNT, BEARER, DIRECTION) IV 下消息异或呈线性（T(m1⊕m2)=T(m1)⊕T(m2)⊕T(0)），且必须使用 ZUC v1.6 及严格唯一的 32-bit COUNT。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper etsi2011ts35221-eia3
symagent repro-paper etsi2011ts35221-eia3 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
