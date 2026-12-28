---
name: paper-hao2014-blake2-boomerang
description: "Paper reproduction playbook for Yonglin Hao (2014, hao2014blake2-boomerang) - The Boomerang Attacks on BLAKE and BLAKE2"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, BLAKE2B, BLAKE2S, 1.1-C, hao2014blake2-boomerang]
---

# 论文复现指南：The Boomerang Attacks on BLAKE and BLAKE2（2014）

## 1. 论文信息与边界声明
- **论文**：Yonglin Hao, *"The Boomerang Attacks on BLAKE and BLAKE2"*（IACR Cryptology ePrint Archive 2014/1012，2014；库内 slug `hao2014blake2-boomerang`）。
- **原始链接**：https://eprint.iacr.org/2014/1012
- **关联算法**：`blake2b`, `blake2s`｜分类：`1.1/C`。
- **严格边界**：严格边界：验证 BLAKE2b 与 BLAKE2s RFC 7693 官方哈希测试向量对齐，不含 7.5/8.5 轮高复杂度理论回旋镖区分器枚举。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs improved boomerang distinguishers on the compression functions of BLAKE and BLAKE2, reaching 7.5/10 rounds of BLAKE2s (complexity 2^184) and 8.5/12 rounds of BLAKE2b (complexity 2^474).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_521_hao2014_blake2_boomerang`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper hao2014blake2-boomerang`）。
- **实测核心指标**：
  - `blake2b_kat_ok`: `True`
  - `blake2s_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hao2014blake2-boomerang
symagent repro-paper hao2014blake2-boomerang --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
