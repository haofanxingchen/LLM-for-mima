---
name: paper-adams1997cast128
description: "Paper reproduction playbook for Carlisle M. Adams (1997, adams1997cast128) - Constructing Symmetric Ciphers Using the CAST Design Procedure (CAST-128 / RFC 2144)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAST128, block-cipher-feistel, adams1997cast128]
---

# 论文复现指南：Constructing Symmetric Ciphers Using the CAST Design Procedure (CAST-128 / RFC 2144)（1997）

## 1. 论文信息与边界声明
- **论文**：Carlisle M. Adams, *"Constructing Symmetric Ciphers Using the CAST Design Procedure (CAST-128 / RFC 2144)"*（Designs, Codes and Cryptography 12(3), pp. 283-316 / IETF RFC 2144，1997；库内 slug `adams1997cast128`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc2144
- **关联算法**：`cast128`｜分类：`block-cipher/feistel`。
- **严格边界**：CAST-128 / CAST-80 / CAST-40 exact verification against all three IETF RFC 2144 Appendix B.1 official KAT vectors.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the CAST design methodology and the 64-bit 12/16-round Feistel block cipher CAST-128 (CAST5) using 8x32 bent-function-based S-boxes and key-dependent rotations (IETF RFC 2144).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_adams1997cast128`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper adams1997cast128`）。
- **实测核心指标**：
  - `rfc2144_128bit_match`: `True`
  - `rfc2144_80bit_match`: `True`
  - `rfc2144_40bit_match`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- CAST-128 (RFC 2144) 12 轮（短密钥 ≤80 bit）与 16 轮（128 bit 密钥）轮函数 F1/F2/F3 周期交替且旋转量 km/kr 取自独立子密钥数组，不可混淆大端字节序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper adams1997cast128
symagent repro-paper adams1997cast128 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
