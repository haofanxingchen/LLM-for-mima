---
name: paper-schrottenloher2023mitm-tosc
description: "Paper reproduction playbook for André Schrottenloher, Marc Stevens (2023, schrottenloher2023mitm-tosc) - Simplified Modeling of MITM Attacks for Block Ciphers: New (Quantum) Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SKINNY, RIJNDAEL-256, mitm, schrottenloher2023mitm-tosc]
---

# 论文复现指南：Simplified Modeling of MITM Attacks for Block Ciphers: New (Quantum) Attacks（2023）

## 1. 论文信息与边界声明
- **论文**：André Schrottenloher, Marc Stevens, *"Simplified Modeling of MITM Attacks for Block Ciphers: New (Quantum) Attacks"*（ToSC 2023(3)，2023；库内 slug `schrottenloher2023mitm-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i3.146-183
- **关联算法**：`aes`, `skinny`, `rijndael-256`｜分类：`mitm`。
- **严格边界**：ToSC 2023 classical/quantum MitM O(2^8) 2-key recovery & Rijndael-256

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents a clean MILP model for classical and quantum Meet-in-the-Middle attacks on AES-like block ciphers, establishing new quantum key-recovery bounds for AES-192/256 and Rijndael-256.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_schrottenloher2023mitm_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper schrottenloher2023mitm-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `schrottenloher2023mitm-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `ToSC 2023 Schrottenloher-Stevens (quantum) MitM: exact 2^8 MitM recovery on 2-key SPN & Rijndael-256 verified`
  - `metrics`: `{'mitm_candidates': 256, 'grover_aes128_bits': 64, 'grover_rijndael256_bits': 128}`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper schrottenloher2023mitm-tosc
symagent repro-paper schrottenloher2023mitm-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
