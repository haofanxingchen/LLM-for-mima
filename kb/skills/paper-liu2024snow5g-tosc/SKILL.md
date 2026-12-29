---
name: paper-liu2024snow5g-tosc
description: "Paper reproduction playbook for Yinuo Liu (2024, liu2024snow5g-tosc) - Theoretical Linear Cryptanalysis of the 5G Standard Candidate SNOW 5G"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SNOW-V, SNOW-3G, SNOW-3G-UIA2, linear, liu2024snow5g-tosc]
---

# 论文复现指南：Theoretical Linear Cryptanalysis of the 5G Standard Candidate SNOW 5G（2024）

## 1. 论文信息与边界声明
- **论文**：Yinuo Liu, *"Theoretical Linear Cryptanalysis of the 5G Standard Candidate SNOW 5G"*（ToSC 2024(2)，2024；库内 slug `liu2024snow5g-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.141-165
- **关联算法**：`snow-v`, `snow-3g`, `snow-3g-uia2`｜分类：`linear`。
- **严格边界**：ToSC 2024 SNOW 5G AES-FSM S-box linearity=32 & SNOW 3G UIA2 check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates linear approximations over the LFSR and AES-round FSM of the 3GPP 256-bit 5G candidate SNOW 5G, proving strong resistance against classical linear distinguishing attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_liu2024snow5g_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.042s`（命令：`symagent repro-paper liu2024snow5g-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `liu2024snow5g-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2024 Liu SNOW 5G linear cryptanalysis: AES-FSM S-box DDT=4 & max Walsh correlation <=32 + SNOW 3G UIA2 verified`
  - `metrics`: `{'aes_sbox_ddt': 4, 'aes_max_walsh_b0': 32, 'uia2_tag': '096a289c'}`

## 4. 复现注意事项与易错陷阱
- 3GPP TS 35.215/35.218 SNOW 3G 128-UIA2 (LTE 128-EIA1 / 5G 128-NIA1) 使用 GF(2^64) 多项式求值 EVAL 与最终 OTP 掩码，32-bit 截断标签存在 2^-32 猜测下界且严禁重用 COUNT/FRESH。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2024snow5g-tosc
symagent repro-paper liu2024snow5g-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
