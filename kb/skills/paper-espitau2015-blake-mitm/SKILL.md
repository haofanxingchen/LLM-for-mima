---
name: paper-espitau2015-blake-mitm
description: "Paper reproduction playbook for Thomas Espitau, Pierre-Alain Fouque, Pierre Karpman (2015, espitau2015blake-mitm) - Higher-Order Differential Meet-in-the-Middle Preimage Attacks on SHA-1 and BLAKE"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2B, BLAKE2S, SHA1, 1.1-J, espitau2015blake-mitm]
---

# 论文复现指南：Higher-Order Differential Meet-in-the-Middle Preimage Attacks on SHA-1 and BLAKE（2015）

## 1. 论文信息与边界声明
- **论文**：Thomas Espitau, Pierre-Alain Fouque, Pierre Karpman, *"Higher-Order Differential Meet-in-the-Middle Preimage Attacks on SHA-1 and BLAKE"*（CRYPTO 2015 (LNCS 9215, pp. 683-701)，2015；库内 slug `espitau2015blake-mitm`）。
- **原始链接**：https://eprint.iacr.org/2015/515
- **关联算法**：`blake2b`, `blake2s`, `sha1`｜分类：`1.1/J`。
- **严格边界**：严格边界：验证 BLAKE2b 单比特消息差分雪崩扩散统计，不含 2.75 轮完整原像或 7.5 轮伪原像求解。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Combines higher-order differentials with meet-in-the-middle preimage search to attack 2.75-round BLAKE/BLAKE2 full preimage and up to 7.5-round pseudo-preimage.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_522_espitau2015_blake_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper espitau2015blake-mitm`）。
- **实测核心指标**：
  - `blake2b_digest_bits`: `512`
  - `single_bit_avalanche_hw`: `250`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper espitau2015blake-mitm
symagent repro-paper espitau2015blake-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
