---
name: paper-kelkar2018wpa2-pbkdf2
description: "Paper reproduction playbook for Mahimna Kelkar, Jens Steube (2018, kelkar2018wpa2-pbkdf2) - Offline Dictionary and PMKID Accelerations Against IEEE 802.11i WPA2-PSK PBKDF2-HMAC-SHA-1"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PBKDF2-SHA1, SCRYPT, ARGON2, kdf-password, kelkar2018wpa2-pbkdf2]
---

# 论文复现指南：Offline Dictionary and PMKID Accelerations Against IEEE 802.11i WPA2-PSK PBKDF2-HMAC-SHA-1（2018）

## 1. 论文信息与边界声明
- **论文**：Mahimna Kelkar, Jens Steube, *"Offline Dictionary and PMKID Accelerations Against IEEE 802.11i WPA2-PSK PBKDF2-HMAC-SHA-1"*（IACR ePrint 2018/926 / Hashcat Technical Note，2018；库内 slug `kelkar2018wpa2-pbkdf2`）。
- **原始链接**：https://eprint.iacr.org/2018/926
- **关联算法**：`pbkdf2-sha1`, `scrypt`, `argon2`｜分类：`kdf-password`。
- **严格边界**：Exact IEEE 802.11i WPA2-PSK 4096-round PMK derivation vs hashlib.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_kelkar2018wpa2_pbkdf2`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.045s`（命令：`symagent repro-paper kelkar2018wpa2-pbkdf2`）。
- **实测核心指标**：
  - `paper_slug`: `kelkar2018wpa2-pbkdf2`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `IEEE 802.11i WPA2-PSK 4096-round 256-bit PMK derivation verified vs hashlib`
  - `metrics`: `{'pmk_prefix': '7467defc001de005'}`

## 4. 复现注意事项与易错陷阱
- PBKDF2-HMAC-SHA-1 (RFC 6070 / WPA2-PSK 4096 轮) 无内存困难性，极易在 GPU/ASIC 上并行字典爆破；新系统必须迁移至 Argon2id 或 scrypt。
- scrypt (RFC 7914) 的核心抗 ASIC 安全依赖 ROMix 顺序写表与数据依赖随机查表，若 N 过小或 r*N 内存总量不足将丧失内存困难优势，且 Salsa20/8 Core 采用小端 32-bit 字序。
- Argon2 (RFC 9106) 单轮纯数据无关 Argon2i 存在 CCS 2016 时空权衡 O(N^1.767)，实际口令存储必须优先采用多轮 Argon2id（t>=3）并校验 fBlaMka 64 位乘法低 32 位掩码与版本号 0x13。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelkar2018wpa2-pbkdf2
symagent repro-paper kelkar2018wpa2-pbkdf2 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
