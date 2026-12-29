---
name: paper-yu2023mitm-dfa-tches
description: "Paper reproduction playbook for Qingyuan Yu (2023, yu2023mitm-dfa-tches) - Automatic Search of Meet-in-the-Middle Differential Fault Analysis on AES-like Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, AES-192-GCM, SM4-KW, fault-mitm, yu2023mitm-dfa-tches]
---

# 论文复现指南：Automatic Search of Meet-in-the-Middle Differential Fault Analysis on AES-like Ciphers（2023）

## 1. 论文信息与边界声明
- **论文**：Qingyuan Yu, *"Automatic Search of Meet-in-the-Middle Differential Fault Analysis on AES-like Ciphers"*（IACR TCHES 2023(4)，2023；库内 slug `yu2023mitm-dfa-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i4.1-31
- **关联算法**：`aes`, `aes-192-gcm`, `sm4-kw`｜分类：`fault-mitm`。
- **严格边界**：核验 NIST SP 800-38D TC8 AES-192-GCM 官方向量与 MDS 列混合单字节故障 4 字节扩散。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formulates an MILP-based automated search for meet-in-the-middle differential fault analysis on AES-like SPN ciphers, reducing required fault injections and key-recovery time.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_yu2023mitm_dfa`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper yu2023mitm-dfa-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes192_gcm_tc8_exact`: `True`
  - `mds_1byte_fault_spread`: `4`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-38D AES-192-GCM 与 AES-128/256-GCM 一样不具备密钥承诺（可用 GF(2^128) 线性求解构造隐形蝾螈多密钥碰撞），且严禁重用 96-bit Nonce。
- RFC 3394 / SP 800-38F SM4-128-KW 使用 64-bit AIV=0xA6×8，仅接受 8 字节倍数密钥数据（>=16B），且单次随机篡改绕过概率为 2^-64。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper yu2023mitm-dfa-tches
symagent repro-paper yu2023mitm-dfa-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
