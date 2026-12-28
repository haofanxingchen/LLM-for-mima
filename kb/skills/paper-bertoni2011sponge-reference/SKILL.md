---
name: paper-bertoni2011sponge-reference
description: "Paper reproduction playbook for Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche (2011, bertoni2011sponge-reference) - Cryptographic Sponge Functions (CSF v0.1)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, ASCON, SPONGENT, monograph-sponge, bertoni2011sponge-reference]
---

# 论文复现指南：Cryptographic Sponge Functions (CSF v0.1)（2011）

## 1. 论文信息与边界声明
- **论文**：Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche, *"Cryptographic Sponge Functions (CSF v0.1)"*（Keccak Team Monograph (SHA-3 / Sponge Construction Reference)，2011；库内 slug `bertoni2011sponge-reference`）。
- **原始链接**：https://keccak.team/files/CSF-0.1.pdf
- **关联算法**：`sha3`, `ascon`, `spongent`｜分类：`monograph/sponge`。
- **严格边界**：Cross-primitive sponge verification across SHA3-256 (FIPS 202), Ascon-Hash, and Spongent-88/80/8.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Authoritative reference monograph on the cryptographic sponge and duplex constructions proving indifferentiability bounds and detailing permutation-based hashing, PRFs, and AEAD.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_bertoni2011sponge_reference`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper bertoni2011sponge-reference`）。
- **实测核心指标**：
  - `sha3_256_empty_match`: `True`
  - `spongent88_ok`: `True`
  - `ascon_hash_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SPONGENT-88/160 左侧注入 lCounter、右侧注入按位反转后的 lCounter，且 pLayer 对最高位 b-1 固定映射至 b-1；不可把 PRESENT-64 的 64 位 pLayer 直接套用到 88/160 位状态。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bertoni2011sponge-reference
symagent repro-paper bertoni2011sponge-reference --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
