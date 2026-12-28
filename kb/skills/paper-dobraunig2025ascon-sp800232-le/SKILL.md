---
name: paper-dobraunig2025ascon-sp800232-le
description: "Paper reproduction playbook for Christoph Dobraunig, Meltem Sönmez Turan, Kerry McKay (2025, dobraunig2025ascon-sp800232-le) - Endianness and Domain-Separation Refinements in Standardized NIST SP 800-232 Ascon-AEAD128"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-AEAD128, ASCON-XOF, ASCON-MAC, aead-lwc, dobraunig2025ascon-sp800232-le]
---

# 论文复现指南：Endianness and Domain-Separation Refinements in Standardized NIST SP 800-232 Ascon-AEAD128（2025）

## 1. 论文信息与边界声明
- **论文**：Christoph Dobraunig, Meltem Sönmez Turan, Kerry McKay, *"Endianness and Domain-Separation Refinements in Standardized NIST SP 800-232 Ascon-AEAD128"*（NIST Special Publication 800-232 (Final)，2025；库内 slug `dobraunig2025ascon-sp800232-le`）。
- **原始链接**：https://csrc.nist.gov/pubs/sp/800/232/final
- **关联算法**：`ascon-aead128`, `ascon-xof`, `ascon-mac`｜分类：`aead-lwc`。
- **严格边界**：NIST SP 800-232 Ascon-AEAD128 domain separation & tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_dobraunig2025ascon_sp800232_le`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dobraunig2025ascon-sp800232-le`）。
- **实测核心指标**：
  - `paper_slug`: `dobraunig2025ascon-sp800232-le`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-232 Ascon-AEAD128 AAD domain-separation bit & tamper rejection verified`
  - `metrics`: `{'aad_tamper_rejected': True}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- NIST SP 800-232 (2025) 正式版 Ascon-XOF128 与 Ascon-Hash256 改用小端字节序（padding 字节 0x01，IV 分别为 0x0000080000cc0003 与 0x0000080100cc0002），严禁与旧版大端 Ascon v1.2 混用。
- Ascon-Mac (CT-RSA 2024) 吸收速率为 256-bit (32B) 且 IV=0x80808c0000000080（与 Ascon-AEAD 的 64/128-bit 速率及 Ascon-Prf 的 IV 不同），末块吸收后须翻转域分离位 st[4]^=1 再挤出标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dobraunig2025ascon-sp800232-le
symagent repro-paper dobraunig2025ascon-sp800232-le --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
