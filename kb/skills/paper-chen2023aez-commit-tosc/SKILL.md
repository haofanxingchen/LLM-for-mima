---
name: paper-chen2023aez-commit-tosc
description: "Paper reproduction playbook for Yu Long Chen, Antonio Flórez-Gutiérrez, Akiko Inoue, Ryoma Ito, Tetsu Iwata, Kazuhiko Minematsu, Nicky Mouha, Yusuke Naito, Ferdinand Sibleyras, Yosuke Todo (2023, chen2023aez-commit-tosc) - Key Committing Security of AEZ and More"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-256-OCB, AES-256-SIV, AES-GCM, committing-aead, chen2023aez-commit-tosc]
---

# 论文复现指南：Key Committing Security of AEZ and More（2023）

## 1. 论文信息与边界声明
- **论文**：Yu Long Chen, Antonio Flórez-Gutiérrez, Akiko Inoue, Ryoma Ito, Tetsu Iwata, Kazuhiko Minematsu, Nicky Mouha, Yusuke Naito, Ferdinand Sibleyras, Yosuke Todo, *"Key Committing Security of AEZ and More"*（IACR ToSC 2023(4)，2023；库内 slug `chen2023aez-commit-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2023.i4.452-488
- **关联算法**：`aes-256-ocb`, `aes-256-siv`, `aes-gcm`｜分类：`committing-aead`。
- **严格边界**：在 RFC 7253 AES-256-OCB3 上实测 AAD 变化引发标签完全分离而密文保持独立的结构特征。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Analyzes key- and context-committing security of robust authenticated encryption designs (AEZ, OCB, SIV-like modes), showing structural conditions under which multi-key collisions arise or are prevented.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_chen2023aez_commit`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper chen2023aez-commit-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_ocb3_aad_tag_separation_ok`: `True`

## 4. 复现注意事项与易错陷阱
- IETF RFC 7253 AES-256-OCB3 彻底免疫 CRYPTO 2019 OCB2 伪造，但标准形式不提供强上下文承诺，且单密钥下必须保证 Nonce 唯一。
- IETF RFC 5297 AES-SIV-512（512-bit 双密钥）严格免疫 Nonce 重用密钥流泄露，但确定性模式会暴露完全相同明文的相等性且须保证 K1≠K2。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chen2023aez-commit-tosc
symagent repro-paper chen2023aez-commit-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
