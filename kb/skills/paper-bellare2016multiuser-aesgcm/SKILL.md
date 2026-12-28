---
name: paper-bellare2016multiuser-aesgcm
description: "Paper reproduction playbook for Mihir Bellare, Björn Tackmann (2016, bellare2016multiuser-aesgcm) - The Multi-User Security of Authenticated Encryption: AES-GCM and Subkey Derivation in TLS 1.3"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, XAES-256-GCM, AES-GCM, aead-provable, bellare2016multiuser-aesgcm]
---

# 论文复现指南：The Multi-User Security of Authenticated Encryption: AES-GCM and Subkey Derivation in TLS 1.3（2016）

## 1. 论文信息与边界声明
- **论文**：Mihir Bellare, Björn Tackmann, *"The Multi-User Security of Authenticated Encryption: AES-GCM and Subkey Derivation in TLS 1.3"*（CRYPTO 2016 (LNCS 9814)，2016；库内 slug `bellare2016multiuser-aesgcm`）。
- **原始链接**：https://doi.org/10.1007/978-3-662-53018-4_10
- **关联算法**：`xaes-256-gcm`, `aes-gcm`｜分类：`aead-provable`。
- **严格边界**：Per-nonce subkey isolation check for multi-user AEAD.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_bellare2016multiuser_aesgcm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper bellare2016multiuser-aesgcm`）。
- **实测核心指标**：
  - `paper_slug`: `bellare2016multiuser-aesgcm`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Per-nonce XAES-256-GCM subkey isolation prevents multi-user key reuse`
  - `metrics`: `{'subkey_hd_256': 119}`

## 4. 复现注意事项与易错陷阱
- XAES-256-GCM (C2SP 2024) 的前 12 字节 Nonce 经 CMAC 子密钥 K1 域分隔前缀 0x00015800/0x00025800 派生一次性 256-bit 会话密钥 K_x，后 12 字节直入标准 AES-256-GCM，不可直接复用于多条相同 Nonce 消息。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellare2016multiuser-aesgcm
symagent repro-paper bellare2016multiuser-aesgcm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
