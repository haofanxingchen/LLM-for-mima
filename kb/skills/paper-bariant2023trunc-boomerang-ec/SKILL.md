---
name: paper-bariant2023trunc-boomerang-ec
description: "Paper reproduction playbook for Augustin Bariant, Gaëtan Leurent (2023, bariant2023trunc-boomerang-ec) - Truncated Boomerang Attacks and Application to AES-Based Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, RIJNDAEL-256, SKINNY, boomerang, bariant2023trunc-boomerang-ec]
---

# 论文复现指南：Truncated Boomerang Attacks and Application to AES-Based Ciphers（2023）

## 1. 论文信息与边界声明
- **论文**：Augustin Bariant, Gaëtan Leurent, *"Truncated Boomerang Attacks and Application to AES-Based Ciphers"*（EUROCRYPT 2023，2023；库内 slug `bariant2023trunc-boomerang-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-30634-1_1
- **关联算法**：`aes`, `rijndael-256`, `skinny`｜分类：`boomerang`。
- **严格边界**：EUROCRYPT 2023 Truncated Boomerang 1r AES byte-to-column propagation

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces truncated boomerang distinguishers over byte-oriented AES-like permutations, improving 5- and 6-round AES distinguisher complexities and attacking AES-based wide-block constructions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch29.py::repro_bariant2023trunc_boomerang_ec`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper bariant2023trunc-boomerang-ec`）。
- **实测核心指标**：
  - `paper_slug`: `bariant2023trunc-boomerang-ec`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `EUROCRYPT 2023 Bariant-Leurent Truncated Boomerang: 1r AES byte-to-column [0,1,2,3] exact propagation verified (16/16)`
  - `metrics`: `{'trials': 16, 'active_bytes_after_1r': [0, 1, 2, 3]}`

## 4. 复现注意事项与易错陷阱
- Daemen-Rijmen 256-bit 分组 / 256-bit 密钥 14 轮 Rijndael-256 的 ShiftRows 偏移为 (0,1,3,4)（非 AES-128 的 (0,1,2,3)），将分组生日界由 2^64 推高至 2^128，但非 NIST FIPS 197 标准。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bariant2023trunc-boomerang-ec
symagent repro-paper bariant2023trunc-boomerang-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch29.py`、`src/symagent/analysis/paper_repro_suite.py`
