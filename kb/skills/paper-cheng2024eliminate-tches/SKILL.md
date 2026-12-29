---
name: paper-cheng2024eliminate-tches
description: "Paper reproduction playbook for Hao Cheng, Daniel Page, Weijia Wang (2024, cheng2024eliminate-tches) - eLIMInate: a Leakage-focused ISE for Masked Implementation"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, ASCON, SM4, side-channel-ise, cheng2024eliminate-tches]
---

# 论文复现指南：eLIMInate: a Leakage-focused ISE for Masked Implementation（2024）

## 1. 论文信息与边界声明
- **论文**：Hao Cheng, Daniel Page, Weijia Wang, *"eLIMInate: a Leakage-focused ISE for Masked Implementation"*（IACR TCHES 2024(2)，2024；库内 slug `cheng2024eliminate-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i2.329-358
- **关联算法**：`aes`, `ascon`, `sm4`｜分类：`side-channel-ise`。
- **严格边界**：验证微架构清零指令消除份额切换转移汉明距离泄露的对称分布性质。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces RISC-V instruction-set extensions that clear hidden microarchitectural pipeline registers between shares, closing transition leakage in masked AES and Ascon software.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_cheng2024eliminate`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cheng2024eliminate-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `cleared_transition_secret_independent`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cheng2024eliminate-tches
symagent repro-paper cheng2024eliminate-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
