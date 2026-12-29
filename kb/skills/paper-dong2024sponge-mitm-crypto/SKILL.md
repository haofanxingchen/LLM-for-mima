---
name: paper-dong2024sponge-mitm-crypto
description: "Paper reproduction playbook for Xiaoyang Dong, Boxin Zhao, Lingyue Qin, Qingliang Hou, Shun Zhang, Xiaoyun Wang (2024, dong2024sponge-mitm-crypto) - Generic Meet-in-the-Middle Attack Frameworks on Sponge Constructions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, SHA3, KECCAK, XOODYAK, sponge-mitm, dong2024sponge-mitm-crypto]
---

# 论文复现指南：Generic Meet-in-the-Middle Attack Frameworks on Sponge Constructions（2024）

## 1. 论文信息与边界声明
- **论文**：Xiaoyang Dong, Boxin Zhao, Lingyue Qin, Qingliang Hou, Shun Zhang, Xiaoyun Wang, *"Generic Meet-in-the-Middle Attack Frameworks on Sponge Constructions"*（CRYPTO 2024，2024；库内 slug `dong2024sponge-mitm-crypto`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-68385-5_1
- **关联算法**：`ascon`, `sha3`, `keccak`, `xoodyak`｜分类：`sponge-mitm`。
- **严格边界**：交叉校验 Ascon-Hash256 与 SHA3-256 的速率-容量参数与单比特翻转输出雪崩界。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Formalizes unified MILP/SAT meet-in-the-middle preimage and second-preimage frameworks across sponge-based hash functions including Ascon-Hash, Keccak/SHA-3, and Xoodyak.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_dong2024sponge_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper dong2024sponge-mitm-crypto`）。
- **实测核心指标**：
  - `verified`: `True`
  - `ascon_hash256_1bit_hd`: `125`
  - `sha3_256_1bit_hd`: `131`
  - `ascon_rate_capacity`: `[64, 256]`
  - `sha3_256_rate_capacity`: `[1088, 512]`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dong2024sponge-mitm-crypto
symagent repro-paper dong2024sponge-mitm-crypto --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
