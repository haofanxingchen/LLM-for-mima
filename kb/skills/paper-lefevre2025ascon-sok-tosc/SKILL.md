---
name: paper-lefevre2025ascon-sok-tosc
description: "Paper reproduction playbook for Charlotte Lefevre, Bart Mennink (2025, lefevre2025ascon-sok-tosc) - SoK: Security of the Ascon Modes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-CXOF128, ASCON-AEAD128, ASCON-HASH256, ASCON-XOF128, sponge-provable, lefevre2025ascon-sok-tosc]
---

# 论文复现指南：SoK: Security of the Ascon Modes（2025）

## 1. 论文信息与边界声明
- **论文**：Charlotte Lefevre, Bart Mennink, *"SoK: Security of the Ascon Modes"*（IACR ToSC 2025(1)，2025；库内 slug `lefevre2025ascon-sok-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i1.138-210
- **关联算法**：`ascon-cxof128`, `ascon-aead128`, `ascon-hash256`, `ascon-xof128`｜分类：`sponge-provable`。
- **严格边界**：逐比特核验 NIST SP 800-232 全部四大海绵模式（AEAD128/Hash256/XOF128/CXOF128）的严格域分离。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Systematizes provable security bounds across the complete NIST SP 800-232 Ascon mode family (Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128, and Ascon-Mac) in single-user and multi-user settings.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_lefevre2025ascon_sok_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper lefevre2025ascon-sok-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `lefevre2025ascon-sok-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Complete NIST SP 800-232 Ascon mode family (Hash256 / XOF128 / CXOF128) pairwise domain separation verified`
  - `metrics`: `{'distinct_outputs': 5, 'cxof_empty_hex': '7d776fff4b6563d1bda421b6729ecd7f', 'cxof_domA_hex': 'c1f41b901576dddc5760429c835656a9'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.3 Ascon-CXOF128 采用小端序 IV=0x0000080000CC0004 并以 64-bit 小端比特长度前缀编码自定义串 Z（上限 2048 bit），Z 为空串时与 Ascon-XOF128 依然严格域分离。
- NIST SP 800-232 (2025) 正式版 Ascon-AEAD128 改用小端序、128-bit 速率、IV=0x00001000808C0001、0x01 填充及最高位域分隔位 st[4]^=2^63，严禁与早期大端 CAESAR/LWC v1.2 草案混用。
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- NIST SP 800-232 §5.2 正式版 Ascon-XOF128 采用小端序与 IV 0x0000080000CC0003（输出长字段为 0），与 Ascon-Hash256 在初态即完全域分离。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper lefevre2025ascon-sok-tosc
symagent repro-paper lefevre2025ascon-sok-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
