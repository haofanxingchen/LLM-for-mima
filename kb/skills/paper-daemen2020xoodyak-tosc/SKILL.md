---
name: paper-daemen2020xoodyak-tosc
description: "Paper reproduction playbook for Joan Daemen, Seth Hoffert, Michaël Peeters, Gilles Van Assche, Ronny Van Keer (2020, daemen2020xoodyak-tosc) - Xoodyak, a Lightweight Cryptographic Scheme (Cyclist Keyed AEAD & Hash Mode)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XOODYAK-AEAD, XOODYAK, XOODOO, 1.2-A, daemen2020xoodyak-tosc]
---

# 论文复现指南：Xoodyak, a Lightweight Cryptographic Scheme (Cyclist Keyed AEAD & Hash Mode)（2020）

## 1. 论文信息与边界声明
- **论文**：Joan Daemen, Seth Hoffert, Michaël Peeters, Gilles Van Assche, Ronny Van Keer, *"Xoodyak, a Lightweight Cryptographic Scheme (Cyclist Keyed AEAD & Hash Mode)"*（IACR ToSC 2020(S1)，2020；库内 slug `daemen2020xoodyak-tosc`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8554
- **关联算法**：`xoodyak-aead`, `xoodyak`, `xoodoo`｜分类：`1.2-A`。
- **严格边界**：Verifies NIST LWC Finalist Xoodyak Keyed Cyclist AEAD encrypt/decrypt and tag consistency.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_daemen2020xoodyak_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper daemen2020xoodyak-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `daemen2020xoodyak-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST LWC Xoodyak Keyed Cyclist AEAD encrypt/decrypt verified`
  - `metrics`: `{'tag_hex': '6be7f822ad935c02184219b7b52fdb4c'}`

## 4. 复现注意事项与易错陷阱
- Xoodyak-AEAD (NIST LWC Finalist) 在密钥 Cyclist 模式下吸收速率 R_kin=44B、加解密速率 R_kout=24B，且 AbsorbKey(0x02)/Absorb(0x03)/Crypt(0x80)/SqueezeTag(0x40) 域字节不可省略或错位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper daemen2020xoodyak-tosc
symagent repro-paper daemen2020xoodyak-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
