---
name: paper-ueno2022reenc-tches
description: "Paper reproduction playbook for Rei Ueno, Keita Xagawa, Yutaro Tanaka, Akira Ito, Junko Takahashi, Naofumi Homma (2022, ueno2022reenc-tches) - Curse of Re-encryption: A Generic Power/EM Analysis on Post-Quantum KEMs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, SHAKE128, SHAKE256, side-channel-pq, ueno2022reenc-tches]
---

# 论文复现指南：Curse of Re-encryption: A Generic Power/EM Analysis on Post-Quantum KEMs（2022）

## 1. 论文信息与边界声明
- **论文**：Rei Ueno, Keita Xagawa, Yutaro Tanaka, Akira Ito, Junko Takahashi, Naofumi Homma, *"Curse of Re-encryption: A Generic Power/EM Analysis on Post-Quantum KEMs"*（IACR TCHES 2022(1)，2022；库内 slug `ueno2022reenc-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2022.i1.296-322
- **关联算法**：`sha3`, `shake128`, `shake256`｜分类：`side-channel-pq`。
- **严格边界**：验证 FO 重加密中 SHAKE256 单比特翻转的完全雪崩与确定性耦合。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates generic power/EM side-channel attacks exploiting Fujisaki-Okamoto re-encryption and symmetric SHA-3/SHAKE calls in post-quantum KEM decapsulation.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_ueno2022reenc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ueno2022reenc-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `shake256_reenc_1bit_hd`: `123`

## 4. 复现注意事项与易错陷阱
- SHAKE128 (NIST FIPS 202) 吸收速率 168 字节、容量 256-bit、域分隔字节 0x1F，与 SHAKE256 (136B 速率) 及 SHA3-256 (0x06 域字节) 严格区分，截短输出 d 比特时抗碰撞强度为 min(d/2, 128)。
- SHAKE128/256 (FIPS 202) 域分隔字节为 0x1F（4-bit 后缀 1111 + pad10*1），不可与 SHA3-256 的 0x06 或原始 Keccak 的 0x01 混淆；短输出截断会等比例降低抗碰撞界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ueno2022reenc-tches
symagent repro-paper ueno2022reenc-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
