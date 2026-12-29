---
name: paper-ito2025pi-dlsca-tches
description: "Paper reproduction playbook for Akira Ito, Rei Ueno, Naofumi Homma (2025, ito2025pi-dlsca-tches) - Perceived Information Revisited II: Information-Theoretical Analysis of Deep-learning Based Side-Channel Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, SM4, ASCON, side-channel-info-theory, ito2025pi-dlsca-tches]
---

# 论文复现指南：Perceived Information Revisited II: Information-Theoretical Analysis of Deep-learning Based Side-Channel Attacks（2025）

## 1. 论文信息与边界声明
- **论文**：Akira Ito, Rei Ueno, Naofumi Homma, *"Perceived Information Revisited II: Information-Theoretical Analysis of Deep-learning Based Side-Channel Attacks"*（IACR TCHES 2025(1)，2025；库内 slug `ito2025pi-dlsca-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i1.450-474
- **关联算法**：`aes`, `sm4`, `ascon`｜分类：`side-channel-info-theory`。
- **严格边界**：精确计算无噪 AES S 盒汉明重量泄露的香农互信息/感知信息 2.5442 bits/trace。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Establishes rigorous information-theoretic perceived-information metrics for evaluating deep-learning profiled side-channel attacks on masked and unmasked symmetric implementations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_ito2025pi_dlsca`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ito2025pi-dlsca-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `aes_sbox_hw_mutual_info_bits`: `2.5442`
  - `key_entropy_bits`: `8.0`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ito2025pi-dlsca-tches
symagent repro-paper ito2025pi-dlsca-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
