---
name: paper-housley2009rfc5649-kwp
description: "Paper reproduction playbook for Russ Housley, Morris Dworkin (2009, housley2009rfc5649-kwp) - Advanced Encryption Standard (AES) Key Wrap with Padding Algorithm (RFC 5649)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-KWP, 1.3-K, housley2009rfc5649-kwp]
---

# 论文复现指南：Advanced Encryption Standard (AES) Key Wrap with Padding Algorithm (RFC 5649)（2009）

## 1. 论文信息与边界声明
- **论文**：Russ Housley, Morris Dworkin, *"Advanced Encryption Standard (AES) Key Wrap with Padding Algorithm (RFC 5649)"*（IETF RFC 5649，2009；库内 slug `housley2009rfc5649-kwp`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc5649
- **关联算法**：`aes-kwp`｜分类：`1.3-K`。
- **严格边界**：Verifies both RFC 5649 Section 6 official AES-KWP test vectors (20-byte multi-block and 7-byte single-block padded).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Extends RFC 3394 AES-KW to arbitrary-length key data using the 64-bit Alternative Initial Value AIV = 0xA65959A6 || MLI and zero padding.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_housley2009rfc5649_kwp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper housley2009rfc5649-kwp`）。
- **实测核心指标**：
  - `rfc5649_vec1_ok`: `True`
  - `rfc5649_vec2_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-KWP (RFC 5649 / SP 800-38F) 对单 8B 块 (n=1) 与多块 (n>=2) 分支处理不同：n=1 仅执行单次 AES_K(AIV||P||0*)，n>=2 执行 6n 步封装循环，且解包须恒定时间校验 AIV 前缀、MLI 范围与零填充。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper housley2009rfc5649-kwp
symagent repro-paper housley2009rfc5649-kwp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
