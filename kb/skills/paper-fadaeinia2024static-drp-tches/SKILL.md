---
name: paper-fadaeinia2024static-drp-tches
description: "Paper reproduction playbook for Bijan Fadaeinia, Tobias Moos, Amir Moradi (2024, fadaeinia2024static-drp-tches) - Static Leakage in Dual-Rail Precharge Logics"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, SKINNY, side-channel-drp, fadaeinia2024static-drp-tches]
---

# 论文复现指南：Static Leakage in Dual-Rail Precharge Logics（2024）

## 1. 论文信息与边界声明
- **论文**：Bijan Fadaeinia, Tobias Moos, Amir Moradi, *"Static Leakage in Dual-Rail Precharge Logics"*（IACR TCHES 2024(4)，2024；库内 slug `fadaeinia2024static-drp-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2024.i4.509-540
- **关联算法**：`aes`, `present`, `skinny`｜分类：`side-channel-drp`。
- **严格边界**：刻画双轨预充电动态平衡 vs 静态漏电不对称性，并联合核验 Wave-14 IDEA/Blowfish/BLAKE2 全系。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates static power side-channel leakage in dual-rail precharge hardware (iMDPL/WDDL) on nanoscale ASICs, showing why logic-level balancing must be paired with Boolean masking.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_fadaeinia2024static_drp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper fadaeinia2024static-drp-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `drp_dynamic_balanced_static_asymmetric`: `True`
  - `wave14_blake2_and_legacy64_ok`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper fadaeinia2024static-drp-tches
symagent repro-paper fadaeinia2024static-drp-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
