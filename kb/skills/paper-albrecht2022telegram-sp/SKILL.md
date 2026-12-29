---
name: paper-albrecht2022telegram-sp
description: "Paper reproduction playbook for Martin R. Albrecht, Lenka Mareková, Kenneth G. Paterson, Igors Stepanovs (2022, albrecht2022telegram-sp) - Four Attacks and a Proof for Telegram"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-IGE, AES, mode-cryptanalysis, albrecht2022telegram-sp]
---

# 论文复现指南：Four Attacks and a Proof for Telegram（2022）

## 1. 论文信息与边界声明
- **论文**：Martin R. Albrecht, Lenka Mareková, Kenneth G. Paterson, Igors Stepanovs, *"Four Attacks and a Proof for Telegram"*（IEEE S&P 2022，2022；库内 slug `albrecht2022telegram-sp`）。
- **原始链接**：https://doi.org/10.1109/SP46214.2022.9833666
- **关联算法**：`aes-ige`, `aes`｜分类：`mode-cryptanalysis`。
- **严格边界**：IEEE S&P 2022 Telegram MTProto 2.0 AES-IGE P0->C0 malleability check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents four practical cryptographic attacks against Telegram's MTProto 2.0 record layer—including message reordering, IND-CCA breaks via AES-IGE padding-length timing side channels, and MAC-then-IGE weaknesses—alongside a formal proof after fixes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_albrecht2022telegram_sp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper albrecht2022telegram-sp`）。
- **实测核心指标**：
  - `paper_slug`: `albrecht2022telegram-sp`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Telegram MTProto AES-IGE malleability & unauthenticated XOR linearity on P0->C0 demonstrated live`
  - `metrics`: `{'p0_to_c0_xor_preserved': True, 'blocks_verified': 2}`

## 4. 复现注意事项与易错陷阱
- Campbell 1978 / Telegram MTProto AES-IGE 使用 32B 双 IV (C0||P0)，单比特密文翻转引发后续全块乱码传播但依然线性可篡改且无法替代 AEAD（见 IEEE S&P 2022）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper albrecht2022telegram-sp
symagent repro-paper albrecht2022telegram-sp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
