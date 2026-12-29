---
name: paper-may2022quantum-period-tosc
description: "Paper reproduction playbook for Alexander May, Lars Schlieper (2022, may2022quantum-period-tosc) - Quantum Period Finding is Compression Robust"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES-CBC-MAC, DESX, AES, quantum-simon-truncation, may2022quantum-period-tosc]
---

# 论文复现指南：Quantum Period Finding is Compression Robust（2022）

## 1. 论文信息与边界声明
- **论文**：Alexander May, Lars Schlieper, *"Quantum Period Finding is Compression Robust"*（IACR ToSC 2022(1)，2022；库内 slug `may2022quantum-period-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i1.183-211
- **关联算法**：`aes-cbc-mac`, `desx`, `aes`｜分类：`quantum-simon-truncation`。
- **严格边界**：在 8-bit Even-Mansour 预言机上实证输出截断至 1-bit 后依然精确保持唯一隐周期 k1。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves that Simon's Q2 quantum period-finding algorithm retains polynomial query complexity even when oracle outputs are truncated to a single bit, broadening quantum cryptanalysis of truncated MACs.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_may2022quantum_period`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper may2022quantum-period-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `one_bit_truncated_unique_period`: `0x5a`
  - `simon_q2_live_verified`: `True`

## 4. 复现注意事项与易错陷阱
- 原始单密钥 CBC-MAC 仅对定长消息安全，变长消息存在 2 次查询拼接伪造 T(M1||(M2^T(M1)))=T(M2)；变长消息必须使用双密钥末步加密 ECBC-MAC (ISO 9797-1 Alg. 2) 或单密钥 CMAC。
- DESX (K2 ^ DES_K(P ^ K1)) 虽将经典穷举安全推高至 ~2^118，但存在显著相关密钥预白化抵消性质，且在量子 Q2 叠加态查询下可被 Leander-May (ASIACRYPT 2017) Grover-meets-Simon 以 O(2^28) 攻破。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper may2022quantum-period-tosc
symagent repro-paper may2022quantum-period-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
