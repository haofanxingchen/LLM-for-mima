---
name: paper-dansarie2021sodark-tosc
description: "Paper reproduction playbook for Marcus Dansarie (2021, dansarie2021sodark-tosc) - Cryptanalysis of the SoDark Cipher for HF Radio Automatic Link Establishment"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, DES, DES-CBC, SKIPJACK, key-recovery, dansarie2021sodark-tosc]
---

# 论文复现指南：Cryptanalysis of the SoDark Cipher for HF Radio Automatic Link Establishment（2021）

## 1. 论文信息与边界声明
- **论文**：Marcus Dansarie, *"Cryptanalysis of the SoDark Cipher for HF Radio Automatic Link Establishment"*（IACR ToSC 2021(3)，2021；库内 slug `dansarie2021sodark-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i3.36-53
- **关联算法**：`des`, `des-cbc`, `skipjack`｜分类：`key-recovery`。
- **严格边界**：复现短分组（24-bit SoDark / 16-bit 缩减模型）码本遍历与 3 对明密文唯一密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Cryptanalyzes the proprietary 24-bit block cipher SoDark used in MIL-STD-188-141 HF radio linking protection, demonstrating practical key recovery via structural differential and codebook attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_dansarie2021sodark`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dansarie2021sodark-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `sodark_block_bits`: `24`
  - `codebook_size_log2`: `24`
  - `recovered_key_unique`: `True`

## 4. 复现注意事项与易错陷阱
- DES-CBC 同时面临 56-bit 密钥穷举与 Sweet32（CCS 2016）64-bit 分组 2^32 块生日碰撞双重致命风险，仅作历史密码分析对照，严禁生产部署。
- Skipjack 32 轮按 8A-8B-8A-8B 非对称切换 Rule A 与 Rule B，且 G 置换为 4 轮 8-bit F-table Feistel；Biham-Biryukov-Shamir 31 轮不可能差分利用的正是 A/B 切换结构。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dansarie2021sodark-tosc
symagent repro-paper dansarie2021sodark-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
