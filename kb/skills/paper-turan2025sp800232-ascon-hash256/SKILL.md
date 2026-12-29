---
name: paper-turan2025sp800232-ascon-hash256
description: "Paper reproduction playbook for Meltem Sönmez Turan, Kerry McKay, Cagdas Calik, Donghoon Chang, Lawrence Bassham (2025, turan2025sp800232-ascon-hash256) - NIST SP 800-232 Section 5.1: Finalized Little-Endian Ascon-Hash256 Standard"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-HASH256, ASCON, hash-sponge, turan2025sp800232-ascon-hash256]
---

# 论文复现指南：NIST SP 800-232 Section 5.1: Finalized Little-Endian Ascon-Hash256 Standard（2025）

## 1. 论文信息与边界声明
- **论文**：Meltem Sönmez Turan, Kerry McKay, Cagdas Calik, Donghoon Chang, Lawrence Bassham, *"NIST SP 800-232 Section 5.1: Finalized Little-Endian Ascon-Hash256 Standard"*（NIST Special Publication 800-232 §5.1，2025；库内 slug `turan2025sp800232-ascon-hash256`）。
- **原始链接**：https://csrc.nist.gov/pubs/sp/800/232/final#section-5-1
- **关联算法**：`ascon-hash256`, `ascon`｜分类：`hash-sponge`。
- **严格边界**：NIST SP 800-232 §5.1 Ascon-Hash256 bit-exact vector

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch26.py::repro_turan2025sp800232_ascon_hash256`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper turan2025sp800232-ascon-hash256`）。
- **实测核心指标**：
  - `paper_slug`: `turan2025sp800232-ascon-hash256`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST SP 800-232 §5.1 Ascon-Hash256 finalized little-endian empty vector verified bit-exact`
  - `metrics`: `{'digest': '0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2'}`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 §5.1 正式版 Ascon-Hash256 采用小端序字节排列、0x01 填充字节与 IV 0x0000080100CC0002（不可与早期大端 Ascon-Hash v1.2 混用）。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper turan2025sp800232-ascon-hash256
symagent repro-paper turan2025sp800232-ascon-hash256 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch26.py`、`src/symagent/analysis/paper_repro_suite.py`
