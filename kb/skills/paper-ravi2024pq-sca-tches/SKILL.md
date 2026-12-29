---
name: paper-ravi2024pq-sca-tches
description: "Paper reproduction playbook for Prasanna Ravi, Thales Paiva, Dirmanto Jap, Jan-Pieter D'Anvers, Shivam Bhasin (2024, ravi2024pq-sca-tches) - Defeating Low-Cost Countermeasures against Side-Channel Attacks in Lattice-based Encryption"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, SHAKE128, SHAKE256, side-channel-pq, ravi2024pq-sca-tches]
---

# 论文复现指南：Defeating Low-Cost Countermeasures against Side-Channel Attacks in Lattice-based Encryption（2024）

## 1. 论文信息与边界声明
- **论文**：Prasanna Ravi, Thales Paiva, Dirmanto Jap, Jan-Pieter D'Anvers, Shivam Bhasin, *"Defeating Low-Cost Countermeasures against Side-Channel Attacks in Lattice-based Encryption"*（IACR TCHES 2024(2)，2024；库内 slug `ravi2024pq-sca-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i2.795-818
- **关联算法**：`sha3`, `shake128`, `shake256`｜分类：`side-channel-pq`。
- **严格边界**：验证后量子 KEM 密钥派生 SHAKE128 单比特种子扰动的完全 256-bit 雪崩。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Shows how hiding/shuffling countermeasures around SHAKE/Keccak and polynomial arithmetic in post-quantum KEMs can be bypassed with single-trace electromagnetic attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_ravi2024pq_sca`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ravi2024pq-sca-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `shake128_1bit_seed_hd`: `121`

## 4. 复现注意事项与易错陷阱
- SHAKE128 (NIST FIPS 202) 吸收速率 168 字节、容量 256-bit、域分隔字节 0x1F，与 SHAKE256 (136B 速率) 及 SHA3-256 (0x06 域字节) 严格区分，截短输出 d 比特时抗碰撞强度为 min(d/2, 128)。
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ravi2024pq-sca-tches
symagent repro-paper ravi2024pq-sca-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
