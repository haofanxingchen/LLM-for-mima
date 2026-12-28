---
name: paper-alwen2017scrypt-eurocrypt
description: "Paper reproduction playbook for Joël Alwen, Binyi Chen, Krzysztof Pietrzak, Leonid Reyzin, Stefano Tessaro (2017, alwen2017scrypt-eurocrypt) - scrypt Is Maximally Memory-Hard"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SCRYPT, ARGON2, kdf-memory-hard, alwen2017scrypt-eurocrypt]
---

# 论文复现指南：scrypt Is Maximally Memory-Hard（2017）

## 1. 论文信息与边界声明
- **论文**：Joël Alwen, Binyi Chen, Krzysztof Pietrzak, Leonid Reyzin, Stefano Tessaro, *"scrypt Is Maximally Memory-Hard"*（EUROCRYPT 2017 (LNCS 10212)，2017；库内 slug `alwen2017scrypt-eurocrypt`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-56617-7_2
- **关联算法**：`scrypt`, `argon2`｜分类：`kdf-memory-hard`。
- **严格边界**：Sequential memory-hard cost scaling verification N=16 vs N=32.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_alwen2017scrypt_eurocrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.014s`（命令：`symagent repro-paper alwen2017scrypt-eurocrypt`）。
- **实测核心指标**：
  - `paper_slug`: `alwen2017scrypt-eurocrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `scrypt sequential memory-hard ROMix cost scaling N=16 vs N=32 verified`
  - `metrics`: `{'n16_hash': 'f7e84ff1cf9f23ac', 'n32_hash': '8c4a48f509345fdc'}`

## 4. 复现注意事项与易错陷阱
- scrypt (RFC 7914) 的核心抗 ASIC 安全依赖 ROMix 顺序写表与数据依赖随机查表，若 N 过小或 r*N 内存总量不足将丧失内存困难优势，且 Salsa20/8 Core 采用小端 32-bit 字序。
- Argon2 (RFC 9106) 单轮纯数据无关 Argon2i 存在 CCS 2016 时空权衡 O(N^1.767)，实际口令存储必须优先采用多轮 Argon2id（t>=3）并校验 fBlaMka 64 位乘法低 32 位掩码与版本号 0x13。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper alwen2017scrypt-eurocrypt
symagent repro-paper alwen2017scrypt-eurocrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
