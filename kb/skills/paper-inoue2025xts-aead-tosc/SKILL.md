---
name: paper-inoue2025xts-aead-tosc
description: "Paper reproduction playbook for Akiko Inoue, Kazuhiko Minematsu, Rei Ueno, Naofumi Homma (2025, inoue2025xts-aead-tosc) - How to Implement Authenticated Encryption on XTS-Enabled Devices"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-256-XTS, AES-XTS, AES-256-GCM, storage-aead, inoue2025xts-aead-tosc]
---

# 论文复现指南：How to Implement Authenticated Encryption on XTS-Enabled Devices（2025）

## 1. 论文信息与边界声明
- **论文**：Akiko Inoue, Kazuhiko Minematsu, Rei Ueno, Naofumi Homma, *"How to Implement Authenticated Encryption on XTS-Enabled Devices"*（IACR ToSC 2025(4)，2025；库内 slug `inoue2025xts-aead-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i4.167-198
- **关联算法**：`aes-256-xts`, `aes-xts`, `aes-256-gcm`｜分类：`storage-aead`。
- **严格边界**：实证裸 XTS-AES-256 遭跨快照块剪贴静默篡改，而叠加 CMAC 认证包装 100% 捕获篡改。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proposes provably secure authenticated encryption constructions built directly atop existing hardware XTS-AES engines, closing the silent block-splice malleability gap of unauthenticated XTS storage.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_inoue2025xts_aead`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper inoue2025xts-aead-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `bare_xts_spliced`: `True`
  - `xts_aead_wrapper_caught_splice`: `True`

## 4. 复现注意事项与易错陷阱
- IEEE P1619 / SP 800-38E XTS-AES-256 仅提供扇区机密性而无认证标签，同扇区历史快照块剪贴可静默篡改明文，高威胁存储须采用认证盘模式。
- AES-XTS (IEEE 1619 / SP 800-38E) 采用两把独立 AES 密钥 (K1 加密数据、K2 加密扇区号生成 GF(2^128) Tweak)，且仅提供机密性不提供完整性认证，须警惕密文篡改与跨扇区移植。
- NIST SP 800-38D AES-256-GCM 虽具后量子 Level 5 密钥强度，但仍严格要求 96-bit IV 全局唯一，重用一次即可通过 Joux GHASH 多项式求根任意伪造标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper inoue2025xts-aead-tosc
symagent repro-paper inoue2025xts-aead-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
