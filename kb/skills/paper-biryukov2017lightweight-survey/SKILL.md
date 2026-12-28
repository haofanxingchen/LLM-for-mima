---
name: paper-biryukov2017lightweight-survey
description: "Paper reproduction playbook for Alex Biryukov, Léo Perrin (2017, biryukov2017lightweight-survey) - State of the Art in Lightweight Symmetric Cryptography"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, GIFT, SKINNY, KLEIN, PRINCE, PRINCEV2, QARMA64, QARMAV2, survey-lightweight, biryukov2017lightweight-survey]
---

# 论文复现指南：State of the Art in Lightweight Symmetric Cryptography（2017）

## 1. 论文信息与边界声明
- **论文**：Alex Biryukov, Léo Perrin, *"State of the Art in Lightweight Symmetric Cryptography"*（IACR ePrint 2017/511 (University of Luxembourg Survey)，2017；库内 slug `biryukov2017lightweight-survey`）。
- **原始链接**：https://eprint.iacr.org/2017/511
- **关联算法**：`present`, `gift`, `skinny`, `klein`, `prince`, `princev2`, `qarma64`, `qarmav2`｜分类：`survey/lightweight`。
- **严格边界**：Unified DDT & structural verification across all 18 4-bit SPN ciphers in SymAgent's solver suite.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Comprehensive taxonomical survey of over 50 lightweight block ciphers, stream ciphers, hash functions, and AEAD schemes with comparative design trade-offs and cryptanalysis summaries.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_biryukov2017lightweight_survey`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper biryukov2017lightweight-survey`）。
- **实测核心指标**：
  - `unified_spn_count`: `18`
  - `spn_names`: `['craft', 'gift', 'gift-cofb', 'klein', 'led', 'mantis', 'midori', 'noekeon', 'photon', 'present', 'prince', 'princev2', 'qarma64', 'qarmav2', 'rectangle', 'serpent', 'skinny', 'spongent']`
  - `all_ddt_bounded`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KLEIN-64/80/96 采用 4-bit 对合 S 盒与 AES 同源 MixNibbles（GF(2^8) 上 2×2 MDS 矩阵），且密钥调度每轮对半交换并 Feistel 异或轮常量。
- PRINCEv2 取消了 PRINCE 的独立白化密钥 k0 并在中间两轮直接注入异或常量 alpha，使全密钥空间等价对称且增强了对相关密钥与单密钥反射攻击的抗性。
- QARMAv2-64 采用全新 4-bit S 盒、4×4 近 MDS 矩阵与双分支 Tweak 置换，单密钥与相关 Tweak 安全界需分别评估。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biryukov2017lightweight-survey
symagent repro-paper biryukov2017lightweight-survey --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
