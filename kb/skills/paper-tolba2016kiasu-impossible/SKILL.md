---
name: paper-tolba2016kiasu-impossible
description: "Paper reproduction playbook for Mohamed Tolba, Ahmed Abdelkhalek, Amr M. Youssef (2016, tolba2016kiasu-impossible) - Impossible Differential Cryptanalysis of Reduced-Round KIASU-BC"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KIASU-BC, AES, 1.1-A, tolba2016kiasu-impossible]
---

# 论文复现指南：Impossible Differential Cryptanalysis of Reduced-Round KIASU-BC（2016）

## 1. 论文信息与边界声明
- **论文**：Mohamed Tolba, Ahmed Abdelkhalek, Amr M. Youssef, *"Impossible Differential Cryptanalysis of Reduced-Round KIASU-BC"*（AFRICACRYPT 2016, LNCS 9646, pp. 117-134，2016；库内 slug `tolba2016kiasu-impossible`）。
- **原始链接**：https://doi.org/10.1007/978-3-319-31517-1_7
- **关联算法**：`kiasu-bc`, `aes`｜分类：`1.1-A`。
- **严格边界**：Proves 4-round AES/KIASU-BC Wide-Trail bound (25 active S-boxes) and demonstrates round-0 related-tweak cancellation.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs 4-round and 5-round related-tweak impossible differentials on KIASU-BC extending key recovery to 8 out of 10 rounds in the single-key related-tweak model.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_tolba2016kiasu_impossible`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.044s`（命令：`symagent repro-paper tolba2016kiasu-impossible`）。
- **实测核心指标**：
  - `aes_wide_trail_4r_min_active`: `25`
  - `related_tweak_r0_exact_cancellation`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper tolba2016kiasu-impossible
symagent repro-paper tolba2016kiasu-impossible --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`
