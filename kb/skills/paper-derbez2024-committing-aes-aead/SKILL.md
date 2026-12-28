---
name: paper-derbez2024-committing-aes-aead
description: "Paper reproduction playbook for Patrick Derbez, Pierre-Alain Fouque, Takanori Isobe, Mostafizar Rahman, André Schrottenloher (2024, derbez2024committing-aes-aead) - Key Committing Attacks against AES-based AEAD Schemes"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AEGIS, ROCCA-S, 2.4-aead, derbez2024committing-aes-aead]
---

# 论文复现指南：Key Committing Attacks against AES-based AEAD Schemes（2024）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Pierre-Alain Fouque, Takanori Isobe, Mostafizar Rahman, André Schrottenloher, *"Key Committing Attacks against AES-based AEAD Schemes"*（IACR ToSC 2024(1), pp. 135-157，2024；库内 slug `derbez2024committing-aes-aead`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.135-157
- **关联算法**：`aegis`, `rocca-s`｜分类：`2.4/aead`。
- **严格边界**：严格边界：验证 AEGIS-128L 认证加解密与跨密钥标签拒绝行为及 128 位标签承诺界分析，不含多密钥碰撞搜索。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Systematically analyzes key-committing (CMT-1/CMT-4) security of AES-round-based AEAD schemes including AEGIS-128L, AEGIS-256, Tiaoxin, and Rocca, presenting practical and generic committing attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_510_derbez2024_committing_aes_aead`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.007s`（命令：`symagent repro-paper derbez2024committing-aes-aead`）。
- **实测核心指标**：
  - `aegis128l_open_ok`: `True`
  - `random_second_key_rejected`: `True`
  - `tag_bits`: `128`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AEGIS-128L 每步执行 8 路并行单轮 AES（含 MixColumns，无末轮省略）且消息长度为小端 64 位比特数；密钥承诺（CMT）攻击不等于标准 Nonce 尊重模型下的机密性破译。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper derbez2024committing-aes-aead
symagent repro-paper derbez2024committing-aes-aead --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
