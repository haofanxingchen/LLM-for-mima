---
name: paper-percival2009scrypt
description: "Paper reproduction playbook for Colin Percival (2009, percival2009scrypt) - Stronger Key Derivation via Sequential Memory-Hard Functions (scrypt)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SCRYPT, SALSA20-8, kdf-memory-hard, percival2009scrypt]
---

# 论文复现指南：Stronger Key Derivation via Sequential Memory-Hard Functions (scrypt)（2009）

## 1. 论文信息与边界声明
- **论文**：Colin Percival, *"Stronger Key Derivation via Sequential Memory-Hard Functions (scrypt)"*（BSDCan 2009 / IETF RFC 7914，2009；库内 slug `percival2009scrypt`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc7914
- **关联算法**：`scrypt`, `salsa20-8`｜分类：`kdf-memory-hard`。
- **严格边界**：Exact RFC 7914 scrypt ROMix/BlockMix/Salsa20-8 verification vs hashlib.scrypt.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_percival2009scrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.005s`（命令：`symagent repro-paper percival2009scrypt`）。
- **实测核心指标**：
  - `paper_slug`: `percival2009scrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `RFC 7914 scrypt pure-Python ROMix+Salsa20/8 matches hashlib.scrypt bit-exact`
  - `metrics`: `{'dk_prefix': '77d6576238657b20', 'bit_exact': True}`

## 4. 复现注意事项与易错陷阱
- scrypt (RFC 7914) 的核心抗 ASIC 安全依赖 ROMix 顺序写表与数据依赖随机查表，若 N 过小或 r*N 内存总量不足将丧失内存困难优势，且 Salsa20/8 Core 采用小端 32-bit 字序。
- Salsa20/8 仅有 4 次双轮，已被 FSE 2008 / ICISC 2012 PNB 差分-线性攻击在 2^250 复杂度下攻破全 8 轮，仅适合作为 scrypt 内部高内存混合核，不宜单独用作长期流加密。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper percival2009scrypt
symagent repro-paper percival2009scrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
