---
name: paper-schaad2002rfc3394-kw
description: "Paper reproduction playbook for Jim Schaad, Russ Housley (2002, schaad2002rfc3394-kw) - Advanced Encryption Standard (AES) Key Wrap Algorithm (RFC 3394)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-KW, 1.3-K, schaad2002rfc3394-kw]
---

# 论文复现指南：Advanced Encryption Standard (AES) Key Wrap Algorithm (RFC 3394)（2002）

## 1. 论文信息与边界声明
- **论文**：Jim Schaad, Russ Housley, *"Advanced Encryption Standard (AES) Key Wrap Algorithm (RFC 3394)"*（IETF RFC 3394 / NIST SP 800-38F，2002；库内 slug `schaad2002rfc3394-kw`）。
- **原始链接**：https://datatracker.ietf.org/doc/html/rfc3394
- **关联算法**：`aes-kw`｜分类：`1.3-K`。
- **严格边界**：Verifies RFC 3394 Section 4.1 AES Key Wrap official KAT and strict AIV integrity tamper rejection.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the 6-round AES Key Wrap algorithm with 64-bit integrity check value AIV=0xA6A6A6A6A6A6A6A6 for wrapping cryptographic keys.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_schaad2002rfc3394_kw`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper schaad2002rfc3394-kw`）。
- **实测核心指标**：
  - `rfc3394_41_ok`: `True`
  - `unwrap_ok`: `True`
  - `tamper_rejected`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- AES-KW (RFC 3394) 默认 64 位完整性初值 A=0xA6A6A6A6A6A6A6A6 并执行 6n 次 AES 分组迭代；解包验证必须恒定时间比对 A，否则易受填充/解包预言机侧信道攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper schaad2002rfc3394-kw
symagent repro-paper schaad2002rfc3394-kw --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
