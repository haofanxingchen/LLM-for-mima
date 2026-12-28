---
name: paper-cho2010-present-linear
description: "Paper reproduction playbook for Joo Yeon Cho (2010, cho2010present-linear) - Linear Cryptanalysis of Reduced-Round PRESENT"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-B, cho2010present-linear]
---

# 论文复现指南：Linear Cryptanalysis of Reduced-Round PRESENT（2010）

## 1. 论文信息与边界声明
- **论文**：Joo Yeon Cho, *"Linear Cryptanalysis of Reduced-Round PRESENT"*（CT-RSA 2010 (LNCS 5985, pp. 302-317)，2010；库内 slug `cho2010present-linear`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-11925-5_21
- **关联算法**：`present`｜分类：`1.1/B`。
- **严格边界**：严格边界：使用 CP-SAT 实时求解 PRESENT 4 轮最优线性特征并校验加解密一致，不含 26 轮 2^64 数据多维线性攻击。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Exploits linear hull clustering of single-bit linear trails in PRESENT to mount a 26/31-round single-key multidimensional linear attack on PRESENT-80 (the non-biclique single-key benchmark).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_525_cho2010_present_linear`（确定性实时计算与自动断言核验）。
- **实测耗时**：`8.442s`（命令：`symagent repro-paper cho2010present-linear`）。
- **实测核心指标**：
  - `present_4r_linear_status`: `OPTIMAL`
  - `present_roundtrip_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cho2010present-linear
symagent repro-paper cho2010present-linear --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
