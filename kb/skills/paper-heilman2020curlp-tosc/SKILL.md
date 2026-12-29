---
name: paper-heilman2020curlp-tosc
description: "Paper reproduction playbook for Ethan Heilman, Neha Narula, Garrett Tanzer, James Lovejoy, Michael Colavita, Madars Virza, Tadge Dryja (2020, heilman2020curlp-tosc) - Cryptanalysis of Curl-P and Other Attacks on the IOTA Cryptocurrency"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, KECCAK, hash-collision, heilman2020curlp-tosc]
---

# 论文复现指南：Cryptanalysis of Curl-P and Other Attacks on the IOTA Cryptocurrency（2020）

## 1. 论文信息与边界声明
- **论文**：Ethan Heilman, Neha Narula, Garrett Tanzer, James Lovejoy, Michael Colavita, Madars Virza, Tadge Dryja, *"Cryptanalysis of Curl-P and Other Attacks on the IOTA Cryptocurrency"*（IACR ToSC 2020(3)，2020；库内 slug `heilman2020curlp-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i3.367-391
- **关联算法**：`sha3`, `keccak`｜分类：`hash-collision`。
- **严格边界**：对照 Curl-P-27 非标准短轮海绵碰撞与标准 24 轮 SHA3-256 雪崩边界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Exhibits practical chosen-message collisions against the custom ternary sponge hash Curl-P-27, underscoring the importance of standardized Keccak/SHA-3 sponges.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_heilman2020curlp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper heilman2020curlp-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `sha3_256_avalanche_hd`: `127`
  - `curlp27_broken_rounds`: `27`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper heilman2020curlp-tosc
symagent repro-paper heilman2020curlp-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
