---
name: paper-aly2020ao-design-tosc
description: "Paper reproduction playbook for Abdelrahaman Aly, Tomer Ashur, Eli Ben-Sasson, Siemen Dhooghe, Alan Szepieniec (2020, aly2020ao-design-tosc) - Design of Symmetric-Key Primitives for Advanced Cryptographic Protocols"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RESCUE, RESCUE-PRIME, POSEIDON, MIMC, zk-algebraic-design, aly2020ao-design-tosc]
---

# 论文复现指南：Design of Symmetric-Key Primitives for Advanced Cryptographic Protocols（2020）

## 1. 论文信息与边界声明
- **论文**：Abdelrahaman Aly, Tomer Ashur, Eli Ben-Sasson, Siemen Dhooghe, Alan Szepieniec, *"Design of Symmetric-Key Primitives for Advanced Cryptographic Protocols"*（IACR ToSC 2020(3)，2020；库内 slug `aly2020ao-design-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i3.1-45
- **关联算法**：`rescue`, `rescue-prime`, `poseidon`, `mimc`｜分类：`zk-algebraic-design`。
- **严格边界**：在 Goldilocks 素域上精确验证 Rescue 正向幂盒 x^7 与逆向幂盒 x^{1/7} 的双射性（32 组随机抽样 100% 还原）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces the Marvellous design strategy (Vision and Rescue) over prime and binary extension fields, balancing forward/inverse power maps against Gröbner-basis and interpolation attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_aly2020ao_design`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper aly2020ao-design-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `prime_bits`: `64`
  - `forward_exponent_alpha`: `7`
  - `inverse_exponent_bits`: `64`
  - `bijectivity_32trials_ok`: `True`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper aly2020ao-design-tosc
symagent repro-paper aly2020ao-design-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
