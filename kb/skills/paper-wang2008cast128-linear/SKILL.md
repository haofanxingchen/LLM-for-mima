---
name: paper-wang2008cast128-linear
description: "Paper reproduction playbook for Meiqin Wang, Xiaoyun Wang, Changhui Hu (2008, wang2008cast128-linear) - New Linear Cryptanalytic Results of Reduced-Round of CAST-128 and CAST-256"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, CAST128, linear-feistel, wang2008cast128-linear]
---

# 论文复现指南：New Linear Cryptanalytic Results of Reduced-Round of CAST-128 and CAST-256（2008）

## 1. 论文信息与边界声明
- **论文**：Meiqin Wang, Xiaoyun Wang, Changhui Hu, *"New Linear Cryptanalytic Results of Reduced-Round of CAST-128 and CAST-256"*（SAC 2008 (LNCS 5381, pp. 429-441)，2008；库内 slug `wang2008cast128-linear`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-04159-4_28
- **关联算法**：`cast128`｜分类：`linear/feistel`。
- **严格边界**：CAST-128 (16r) & CAST-80 (12r) avalanche & full-round linear mask neutrality audit complementing SAC 2008 6-round linear results.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents improved linear and multidimensional linear cryptanalysis of reduced-round CAST-128 reaching 6 rounds with practical data/time improvements over earlier attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_wang2008cast128_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.008s`（命令：`symagent repro-paper wang2008cast128-linear`）。
- **实测核心指标**：
  - `cast128_16r_avg_avalanche_bits`: `32.0`
  - `cast80_12r_avg_avalanche_bits`: `32.2`
  - `full_16r_sample_linear_bias`: `0.0176`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- CAST-128 (RFC 2144) 12 轮（短密钥 ≤80 bit）与 16 轮（128 bit 密钥）轮函数 F1/F2/F3 周期交替且旋转量 km/kr 取自独立子密钥数组，不可混淆大端字节序。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper wang2008cast128-linear
symagent repro-paper wang2008cast128-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
