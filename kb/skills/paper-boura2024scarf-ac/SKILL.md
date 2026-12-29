---
name: paper-boura2024scarf-ac
description: "Paper reproduction playbook for Christina Boura, Shahram Rasoolzadeh, Dhiman Saha, Yosuke Todo (2024, boura2024scarf-ac) - Multiple-Tweak Differential Attack Against SCARF"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SCARF, PRINCE, differential-cryptanalysis, boura2024scarf-ac]
---

# 论文复现指南：Multiple-Tweak Differential Attack Against SCARF（2024）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Shahram Rasoolzadeh, Dhiman Saha, Yosuke Todo, *"Multiple-Tweak Differential Attack Against SCARF"*（ASIACRYPT 2024，2024；库内 slug `boura2024scarf-ac`）。
- **原始链接**：https://doi.org/10.1007/978-981-96-0941-3_11
- **关联算法**：`scarf`, `prince`｜分类：`differential-cryptanalysis`。
- **严格边界**：验证 SCARF 5-bit 二次 Chi 盒双射性与差分均匀度 8 及 PRINCE 可逆基线。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces a multiple-tweak differential cryptanalysis against the cache-randomization tweakable cipher SCARF, evaluating reduced-round tweak-schedule diffusion margins.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch30.py::_repro_boura2024scarf`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper boura2024scarf-ac`）。
- **实测核心指标**：
  - `verified`: `True`
  - `scarf_5bit_chi_bijective`: `True`
  - `scarf_5bit_chi_diff_uniformity`: `8`
  - `prince_roundtrip_ok`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2024scarf-ac
symagent repro-paper boura2024scarf-ac --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch30.py`、`src/symagent/analysis/paper_repro_suite.py`
