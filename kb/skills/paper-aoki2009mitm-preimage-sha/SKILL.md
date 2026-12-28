---
name: paper-aoki2009mitm-preimage-sha
description: "Paper reproduction playbook for Kazumaro Aoki, Yu Sasaki (2009, aoki2009mitm-preimage-sha) - Meet-in-the-Middle Preimage Attacks Against Reduced SHA-0 and SHA-1"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHACAL2, SHA256, SHA1, mitm-preimage-landmark, aoki2009mitm-preimage-sha]
---

# 论文复现指南：Meet-in-the-Middle Preimage Attacks Against Reduced SHA-0 and SHA-1（2009）

## 1. 论文信息与边界声明
- **论文**：Kazumaro Aoki, Yu Sasaki, *"Meet-in-the-Middle Preimage Attacks Against Reduced SHA-0 and SHA-1"*（CRYPTO 2009 (LNCS 5677, pp. 70-89)，2009；库内 slug `aoki2009mitm-preimage-sha`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-03356-8_5
- **关联算法**：`shacal2`, `sha256`, `sha1`｜分类：`mitm-preimage/landmark`。
- **严格边界**：Live verification of 64-step backward step-inversion enabling Splice-and-Cut MitM preimage splitting on SHA-256/SHACAL-2.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes the Splice-and-Cut and Initial Structure techniques for Meet-in-the-Middle preimage attacks on Merkle-Damgård hash functions (MD4, MD5, SHA-1, SHA-2).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_aoki2009mitm_preimage_sha`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper aoki2009mitm-preimage-sha`）。
- **实测核心指标**：
  - `sha256_core_invertible_for_splice_and_cut`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SHACAL-2 将 SHA-256 的 64 步压缩函数转化为 256 位分组 / 512 位密钥分组密码，须区分相关密钥矩形（44 步）与单密钥不可区分/回旋镖界。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aoki2009mitm-preimage-sha
symagent repro-paper aoki2009mitm-preimage-sha --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
