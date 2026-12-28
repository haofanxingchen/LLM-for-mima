---
name: paper-dobraunig2021asconmac
description: "Paper reproduction playbook for Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer (2021, dobraunig2021asconmac) - Ascon-Mac, Ascon-Prf, and Short-Input Ascon-PrfShort"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-MAC, ASCON, ASCON-XOF, mac-sponge, dobraunig2021asconmac]
---

# 论文复现指南：Ascon-Mac, Ascon-Prf, and Short-Input Ascon-PrfShort（2021）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Maria Eichlseder, Florian Mendel, Martin Schläffer, *"Ascon-Mac, Ascon-Prf, and Short-Input Ascon-PrfShort"*（IACR ePrint 2021/1574 / CT-RSA 2024，2021；库内 slug `dobraunig2021asconmac`）。
- **原始链接**：https://eprint.iacr.org/2021/1574
- **关联算法**：`ascon-mac`, `ascon`, `ascon-xof`｜分类：`mac-sponge`。
- **严格边界**：Ascon-Mac vs Ascon-Prf IV domain separation verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_dobraunig2021asconmac`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2021asconmac`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2021asconmac`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Ascon-Mac vs Ascon-Prf IV domain separation & 256-bit rate sponge verified`
  - `metrics`: `{'mac_empty': 'eb1af688825d66bf2d53e135f9323315', 'prf_prefix': '2a766fe9a4894073'}`

## 4. 复现注意事项与易错陷阱
- Ascon-Mac (CT-RSA 2024) 吸收速率为 256-bit (32B) 且 IV=0x80808c0000000080（与 Ascon-AEAD 的 64/128-bit 速率及 Ascon-Prf 的 IV 不同），末块吸收后须翻转域分离位 st[4]^=1 再挤出标签。
- NIST SP 800-232 (2025) 正式版 Ascon-XOF128 与 Ascon-Hash256 改用小端字节序（padding 字节 0x01，IV 分别为 0x0000080000cc0003 与 0x0000080100cc0002），严禁与旧版大端 Ascon v1.2 混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2021asconmac
symagent repro-paper dobraunig2021asconmac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
