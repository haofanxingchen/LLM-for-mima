---
name: paper-gueron2011sha512-256
description: "Paper reproduction playbook for Shay Gueron, Simon Johnson, Jesse Walker (2011, gueron2011sha512-256) - SHA-512/256: Truncated 64-Bit SHA-2 Family Immune to Length-Extension Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA512-256, SHA384, SHA512, hash-sha2, gueron2011sha512-256]
---

# 论文复现指南：SHA-512/256: Truncated 64-Bit SHA-2 Family Immune to Length-Extension Attacks（2011）

## 1. 论文信息与边界声明
- **论文**：Shay Gueron, Simon Johnson, Jesse Walker, *"SHA-512/256: Truncated 64-Bit SHA-2 Family Immune to Length-Extension Attacks"*（IACR ePrint 2010/548 / NIST FIPS 180-4，2011；库内 slug `gueron2011sha512-256`）。
- **原始链接**：https://eprint.iacr.org/2010/548
- **关联算法**：`sha512-256`, `sha384`, `sha512`｜分类：`hash-sha2`。
- **严格边界**：Bit-exact FIPS 180-4 SHA-512/256 official empty & 'abc' vectors.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch25.py::repro_gueron2011sha512_256`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper gueron2011sha512-256`）。
- **实测核心指标**：
  - `paper_slug`: `gueron2011sha512-256`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `NIST FIPS 180-4 SHA-512/256 official empty & 'abc' vectors verified bit-exact`
  - `metrics`: `{'abc_prefix': '53048e2681941ef9'}`

## 4. 复现注意事项与易错陷阱
- SHA-512/256 (FIPS 180-4 §5.3.6.2) 在 64 位处理器上吞吐显著高于 SHA-256 且天然免疫长度扩展攻击，但其专用 IV 与 SHA-512 截断前 256 位完全不同。
- SHA-384 (FIPS 180-4) 复用 80 轮 SHA-512 压缩核心但采用独立初值并截断输出 384 位，天然免疫经典 Merkle-Damgård 长度扩展攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper gueron2011sha512-256
symagent repro-paper gueron2011sha512-256 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch25.py`、`src/symagent/analysis/paper_repro_suite.py`
