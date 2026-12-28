---
name: paper-bellizia2020spook
description: "Paper reproduction playbook for Davide Bellizia, Francesco Berti, Olivier Bronchain, Gaëtan Cassiers, Sébastien Duval, Chun Guo, Gregor Leander, Gaëtan Leurent, Itamar Levi, Charles Momin, Olivier Pereira, Thomas Peters, François-Xavier Standaert, Balazs Udvarhelyi, Friedrich Wiemer (2020, bellizia2020spook) - Spook: Sponge-Based Leakage-Resistant Authenticated Encryption with a Masked Tweakable Block Cipher (Clyde-128)"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPOOK, 1.3-K, bellizia2020spook]
---

# 论文复现指南：Spook: Sponge-Based Leakage-Resistant Authenticated Encryption with a Masked Tweakable Block Cipher (Clyde-128)（2020）

## 1. 论文信息与边界声明
- **论文**：Davide Bellizia, Francesco Berti, Olivier Bronchain, Gaëtan Cassiers, Sébastien Duval, Chun Guo, Gregor Leander, Gaëtan Leurent, Itamar Levi, Charles Momin, Olivier Pereira, Thomas Peters, François-Xavier Standaert, Balazs Udvarhelyi, Friedrich Wiemer, *"Spook: Sponge-Based Leakage-Resistant Authenticated Encryption with a Masked Tweakable Block Cipher (Clyde-128)"*（IACR ToSC 2020 / NIST LWC R2，2020；库内 slug `bellizia2020spook`）。
- **原始链接**：https://tosc.iacr.org/index.php/ToSC/article/view/8623
- **关联算法**：`spook`｜分类：`1.3-K`。
- **严格边界**：Verifies Spook/Clyde-128 4-AND bitsliced S-box invariants and exact 64-bit L-box invertibility across 32 random pairs.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Specifies the Spook v2 leakage-resilient AEAD suite and its 6-step bitsliced LS-design tweakable block cipher Clyde-128 with 4-AND S-box and 64-bit L-box.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_bellizia2020spook`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper bellizia2020spook`）。
- **实测核心指标**：
  - `sbox_du`: `4`
  - `sbox_nl`: `4.0`
  - `lbox_32pair_invertible`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Spook/Clyde-128 (ToSC 2020) 采用 4-AND 比特切片 4-bit S 盒与 64 位双字 L-box，每步包含 2 轮 S-box+L-box 与 1 次 Tweakey 注入，适合一阶/高阶掩码防侧信道实现。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bellizia2020spook
symagent repro-paper bellizia2020spook --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
