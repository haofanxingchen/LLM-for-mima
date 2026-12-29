---
name: paper-chan2022committing-esorics
description: "Paper reproduction playbook for John Chan, Phillip Rogaway (2022, chan2022committing-esorics) - On Committing Authenticated-Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-GCM, AES-256-GCM, AES-192-GCM, CHACHA20-POLY1305, committing-aead, chan2022committing-esorics]
---

# 论文复现指南：On Committing Authenticated-Encryption（2022）

## 1. 论文信息与边界声明
- **论文**：John Chan, Phillip Rogaway, *"On Committing Authenticated-Encryption"*（ESORICS 2022，2022；库内 slug `chan2022committing-esorics`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-17146-8_14
- **关联算法**：`aes-gcm`, `aes-256-gcm`, `aes-192-gcm`, `chacha20-poly1305`｜分类：`committing-aead`。
- **严格边界**：联动 Engine #48 在真实 PyCryptodome AES-GCM 构造双密钥碰撞并验证 CTX 变换 100% 阻断。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes key- and context-committing authenticated encryption (cAE) and introduces the generic zero-ciphertext-expansion CTX transform binding (K, N, A, T) via a collision-resistant hash.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_chan2022committing`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.142s`（命令：`symagent repro-paper chan2022committing-esorics`）。
- **实测核心指标**：
  - `verified`: `True`
  - `gcm_dual_key_collision_live`: `True`
  - `ctx_transform_blocks_collision`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38D AES-256-GCM 虽具后量子 Level 5 密钥强度，但仍严格要求 96-bit IV 全局唯一，重用一次即可通过 Joux GHASH 多项式求根任意伪造标签。
- NIST SP 800-38D AES-192-GCM 与 AES-128/256-GCM 一样不具备密钥承诺（可用 GF(2^128) 线性求解构造隐形蝾螈多密钥碰撞），且严禁重用 96-bit Nonce。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper chan2022committing-esorics
symagent repro-paper chan2022committing-esorics --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
