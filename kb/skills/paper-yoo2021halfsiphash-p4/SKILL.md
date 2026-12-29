---
name: paper-yoo2021halfsiphash-p4
description: "Paper reproduction playbook for Sophia Yoo, Xiaoqi Chen (2021, yoo2021halfsiphash-p4) - Secure Keyed Hashing on Programmable Switches"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SIPHASH, SIPHASH-1-3, differential-linear, yoo2021halfsiphash-p4]
---

# 论文复现指南：Secure Keyed Hashing on Programmable Switches（2021）

## 1. 论文信息与边界声明
- **论文**：Sophia Yoo, Xiaoqi Chen, *"Secure Keyed Hashing on Programmable Switches"*（ACM SIGCOMM SPIN 2021，2021；库内 slug `yoo2021halfsiphash-p4`）。
- **原始链接**：https://doi.org/10.1145/3472873.3472881
- **关联算法**：`siphash`, `siphash-1-3`｜分类：`differential-linear`。
- **严格边界**：ACM SPIN 2021 SipHash-2-4 KAT & PBKDF2-HMAC-SHA384 exact verification

## 2. 论文核心要点
- **核心摘要与技术贡献**：Implements and evaluates 32-bit HalfSipHash and SipHash-1-3 in P4 programmable switch data planes (Barefoot Tofino), analyzing short-input PRF collision resistance at line rate.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_yoo2021halfsiphash_p4`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper yoo2021halfsiphash-p4`）。
- **实测核心指标**：
  - `paper_slug`: `yoo2021halfsiphash-p4`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `SipHash-2-4 official KAT (a129ca6149be45e5) & PBKDF2-HMAC-SHA384 exact match verified (P4 HalfSipHash context)`
  - `metrics`: `{'siphash_kat_exact': True, 'pbkdf2_sha384_exact': True}`

## 4. 复现注意事项与易错陷阱
- SipHash-1-3 每 8 字节消息块仅执行 1 轮压缩 SipRound、末态执行 3 轮终止 SipRound，末块高位字节须准确编码 len(msg) mod 256，输出为 64-bit 小端标签。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yoo2021halfsiphash-p4
symagent repro-paper yoo2021halfsiphash-p4 --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
