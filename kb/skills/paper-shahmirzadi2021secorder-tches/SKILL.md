---
name: paper-shahmirzadi2021secorder-tches
description: "Paper reproduction playbook for Aein Rezaei Shahmirzadi, Amir Moradi (2021, shahmirzadi2021secorder-tches) - Second-Order SCA Security with almost no Fresh Randomness"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, PRESENT, AES, side-channel-masking, shahmirzadi2021secorder-tches]
---

# 论文复现指南：Second-Order SCA Security with almost no Fresh Randomness（2021）

## 1. 论文信息与边界声明
- **论文**：Aein Rezaei Shahmirzadi, Amir Moradi, *"Second-Order SCA Security with almost no Fresh Randomness"*（IACR TCHES 2021(3)，2021；库内 slug `shahmirzadi2021secorder-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2021.i3.708-755
- **关联算法**：`ascon`, `present`, `aes`｜分类：`side-channel-masking`。
- **严格边界**：联动 Engine #47 核算 Ascon 5-bit Chi AND 深度=1 及 2 阶 ISW 随机比特开销（15 bits/S-box）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs 2nd-order glitch-resistant hardware masked gadgets for cubic and quadratic S-boxes using dramatically reduced fresh randomness budgets verified by SILVER.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_shahmirzadi2021secorder`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper shahmirzadi2021secorder-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `ascon_isw2_random_bits`: `15`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper shahmirzadi2021secorder-tches
symagent repro-paper shahmirzadi2021secorder-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
