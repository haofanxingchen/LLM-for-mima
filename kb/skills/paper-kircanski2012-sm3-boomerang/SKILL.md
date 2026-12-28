---
name: paper-kircanski2012-sm3-boomerang
description: "Paper reproduction playbook for Aleksandar Kircanski, Yanzhao Shen, Gaoli Wang, Amr M. Youssef (2012, kircanski2012sm3-boomerang) - Boomerang and Slide-Rotational Analysis of the SM3 Hash Function"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SM3, 1.1-J, kircanski2012sm3-boomerang]
---

# 论文复现指南：Boomerang and Slide-Rotational Analysis of the SM3 Hash Function（2012）

## 1. 论文信息与边界声明
- **论文**：Aleksandar Kircanski, Yanzhao Shen, Gaoli Wang, Amr M. Youssef, *"Boomerang and Slide-Rotational Analysis of the SM3 Hash Function"*（SAC 2012 (LNCS 7707, pp. 304-320)，2012；库内 slug `kircanski2012sm3-boomerang`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-35999-6_20
- **关联算法**：`sm3`｜分类：`1.1/J`。
- **严格边界**：严格边界：验证 SM3-256 国密标准测试向量对齐，不含 35/36 步完整压缩函数回旋镖四元组搜索。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents 32-to-35-step boomerang distinguishers on the SM3 compression function (later refined up to 36/64 steps), establishing SM3's compression distinguisher frontier alongside 30–32-step preimage attacks.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_529_kircanski2012_sm3_boomerang`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper kircanski2012sm3-boomerang`）。
- **实测核心指标**：
  - `sm3_abc_aligned`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper kircanski2012sm3-boomerang
symagent repro-paper kircanski2012sm3-boomerang --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
