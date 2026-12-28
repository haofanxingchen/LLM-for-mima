---
name: paper-kelsey1997related-key-tea
description: "Paper reproduction playbook for John Kelsey, Bruce Schneier, David Wagner (1997, kelsey1997related-key-tea) - Related-Key Cryptanalysis of 3-WAY, Biham-DES, CAST, DES-X, NewDES, RC2, and TEA"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TEA, XTEA, related-key-landmark, kelsey1997related-key-tea]
---

# 论文复现指南：Related-Key Cryptanalysis of 3-WAY, Biham-DES, CAST, DES-X, NewDES, RC2, and TEA（1997）

## 1. 论文信息与边界声明
- **论文**：John Kelsey, Bruce Schneier, David Wagner, *"Related-Key Cryptanalysis of 3-WAY, Biham-DES, CAST, DES-X, NewDES, RC2, and TEA"*（ICICS 1997 (LNCS 1334, pp. 233-246)，1997；库内 slug `kelsey1997related-key-tea`）。
- **原始链接**：https://doi.org/10.1007/BFb0028479
- **关联算法**：`tea`, `xtea`｜分类：`related-key/landmark`。
- **严格边界**：Live proof of Kelsey-Schneier-Wagner's 4-way equivalent key classes on full 64-round TEA (128 -> 126 effective bits).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Discovers TEA's 4-way equivalent key classes (reducing effective key entropy from 128 to 126 bits) and practical 2^23 chosen-plaintext related-key attack, motivating the redesign XTEA.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_kelsey1997related_key_tea`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper kelsey1997related-key-tea`）。
- **实测核心指标**：
  - `distinct_keys_tested`: `4`
  - `all_4_keys_produce_identical_ciphertexts`: `True`
  - `effective_key_entropy_bits`: `126`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kelsey1997related-key-tea
symagent repro-paper kelsey1997related-key-tea --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
