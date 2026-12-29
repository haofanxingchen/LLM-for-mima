---
name: paper-cogliati2023telegram-tosc
description: "Paper reproduction playbook for Benoît Cogliati, Jordan Ethan, Ashwin Jha (2023, cogliati2023telegram-tosc) - Subverting Telegram's End-to-End Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-IGE, AES, mode-subversion, cogliati2023telegram-tosc]
---

# 论文复现指南：Subverting Telegram's End-to-End Encryption（2023）

## 1. 论文信息与边界声明
- **论文**：Benoît Cogliati, Jordan Ethan, Ashwin Jha, *"Subverting Telegram's End-to-End Encryption"*（IACR ToSC 2023(1)，2023；库内 slug `cogliati2023telegram-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i1.5-40
- **关联算法**：`aes-ige`, `aes`｜分类：`mode-subversion`。
- **严格边界**：在 AES-IGE 模式下实证随机填充字节构成不影响合法解密的隐蔽信道（ASA 机制）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates covert algorithm-substitution attacks on Telegram MTProto 2.0 AES-IGE secret chats exploiting randomized padding bytes to exfiltrate session keys undetectably.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_cogliati2023telegram`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper cogliati2023telegram-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `payload_identical_after_decrypt`: `True`
  - `ciphertext_covert_channel_distinct`: `True`

## 4. 复现注意事项与易错陷阱
- Campbell 1978 / Telegram MTProto AES-IGE 使用 32B 双 IV (C0||P0)，单比特密文翻转引发后续全块乱码传播但依然线性可篡改且无法替代 AEAD（见 IEEE S&P 2022）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cogliati2023telegram-tosc
symagent repro-paper cogliati2023telegram-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
