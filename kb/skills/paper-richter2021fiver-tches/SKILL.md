---
name: paper-richter2021fiver-tches
description: "Paper reproduction playbook for Jan Richter-Brockmann, Aein Rezaei Shahmirzadi, Pascal Sasdrich, Amir Moradi, Tim Güneysu (2021, richter2021fiver-tches) - FIVER - Robust Verification of Countermeasures against Fault Injections"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, SM4-KW, fault-verification, richter2021fiver-tches]
---

# 论文复现指南：FIVER - Robust Verification of Countermeasures against Fault Injections（2021）

## 1. 论文信息与边界声明
- **论文**：Jan Richter-Brockmann, Aein Rezaei Shahmirzadi, Pascal Sasdrich, Amir Moradi, Tim Güneysu, *"FIVER - Robust Verification of Countermeasures against Fault Injections"*（IACR TCHES 2021(4)，2021；库内 slug `richter2021fiver-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i4.447-473
- **关联算法**：`aes`, `present`, `sm4-kw`｜分类：`fault-verification`。
- **严格边界**：联动 Engine #48 实测 RFC 3394 AES-256-KW 与国密 SM4-KW 64-bit AIV 捕获 100/100 单比特故障注入。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces FIVER, an automated gate-level formal verification framework checking dual-rail and error-detecting hardware countermeasures against arbitrary multi-bit transient and stuck-at faults.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_richter2021fiver`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.17s`（命令：`symagent repro-paper richter2021fiver-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes256_kw_caught`: `100`
  - `sm4_kw_caught`: `100`

## 4. 复现注意事项与易错陷阱
- RFC 3394 / SP 800-38F SM4-128-KW 使用 64-bit AIV=0xA6×8，仅接受 8 字节倍数密钥数据（>=16B），且单次随机篡改绕过概率为 2^-64。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper richter2021fiver-tches
symagent repro-paper richter2021fiver-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
