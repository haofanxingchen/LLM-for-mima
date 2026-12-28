---
name: paper-alwen2016argon2i-ccs
description: "Paper reproduction playbook for Joël Alwen, Jeremiah Blocki (2016, alwen2016argon2i-ccs) - Efficiently Computing Data-Independent Memory-Hard Functions (Argon2i Time-Memory Tradeoffs)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ARGON2, SCRYPT, kdf-memory-hard, alwen2016argon2i-ccs]
---

# 论文复现指南：Efficiently Computing Data-Independent Memory-Hard Functions (Argon2i Time-Memory Tradeoffs)（2016）

## 1. 论文信息与边界声明
- **论文**：Joël Alwen, Jeremiah Blocki, *"Efficiently Computing Data-Independent Memory-Hard Functions (Argon2i Time-Memory Tradeoffs)"*（ACM CCS 2016，2016；库内 slug `alwen2016argon2i-ccs`）。
- **原始链接**：https://doi.org/10.1145/2976749.2978356
- **关联算法**：`argon2`, `scrypt`｜分类：`kdf-memory-hard`。
- **严格边界**：Exact RFC 9106 §5.1/5.2 Argon2d vs data-independent Argon2i verification.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch24.py::repro_alwen2016argon2i_ccs`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.097s`（命令：`symagent repro-paper alwen2016argon2i-ccs`）。
- **实测核心指标**：
  - `paper_slug`: `alwen2016argon2i-ccs`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Argon2d vs data-independent Argon2i RFC 9106 §5.1/5.2 mode separation verified`
  - `metrics`: `{'argon2d_ok': True, 'argon2i_ok': True}`

## 4. 复现注意事项与易错陷阱
- Argon2 (RFC 9106) 单轮纯数据无关 Argon2i 存在 CCS 2016 时空权衡 O(N^1.767)，实际口令存储必须优先采用多轮 Argon2id（t>=3）并校验 fBlaMka 64 位乘法低 32 位掩码与版本号 0x13。
- scrypt (RFC 7914) 的核心抗 ASIC 安全依赖 ROMix 顺序写表与数据依赖随机查表，若 N 过小或 r*N 内存总量不足将丧失内存困难优势，且 Salsa20/8 Core 采用小端 32-bit 字序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper alwen2016argon2i-ccs
symagent repro-paper alwen2016argon2i-ccs --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch24.py`、`src/symagent/analysis/paper_repro_suite.py`
