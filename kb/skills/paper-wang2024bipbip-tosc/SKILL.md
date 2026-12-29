---
name: paper-wang2024bipbip-tosc
description: "Paper reproduction playbook for Jinliang Wang, Christina Boura, Patrick Derbez, Kai Hu, Muzhou Li, Meiqin Wang (2024, wang2024bipbip-tosc) - Cryptanalysis of Full-Round BipBip"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRINCE, QARMA64, SKINNY, mitm-cryptanalysis, wang2024bipbip-tosc]
---

# 论文复现指南：Cryptanalysis of Full-Round BipBip（2024）

## 1. 论文信息与边界声明
- **论文**：Jinliang Wang, Christina Boura, Patrick Derbez, Kai Hu, Muzhou Li, Meiqin Wang, *"Cryptanalysis of Full-Round BipBip"*（IACR ToSC 2024(2)，2024；库内 slug `wang2024bipbip-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i2.68-84
- **关联算法**：`prince`, `qarma64`, `skinny`｜分类：`mitm-cryptanalysis`。
- **严格边界**：核算 24-bit BipBip 码本 2^24 与 DS-MitM 可行性并对照 64-bit PRINCE 双向加解密。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Mounts a Demirci-Selçuk meet-in-the-middle attack breaking all 11 rounds of the 24-bit pointer-encryption tweakable block cipher BipBip, illustrating small-block low-latency pitfalls.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_wang2024bipbip`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper wang2024bipbip-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `bipbip_block_bits`: `24`
  - `prince_64b_ok`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2024bipbip-tosc
symagent repro-paper wang2024bipbip-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
