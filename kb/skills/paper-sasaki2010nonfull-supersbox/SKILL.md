---
name: paper-sasaki2010nonfull-supersbox
description: "Paper reproduction playbook for Yu Sasaki, Yang Li, Lei Wang, Kazuo Sakiyama, Kazuo Ohta (2010, sasaki2010nonfull-supersbox) - Non-Full-Active Super-Sbox Analysis: Applications to ECHO and Grøstl"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GROESTL, AES, rebound-super-sbox, sasaki2010nonfull-supersbox]
---

# 论文复现指南：Non-Full-Active Super-Sbox Analysis: Applications to ECHO and Grøstl（2010）

## 1. 论文信息与边界声明
- **论文**：Yu Sasaki, Yang Li, Lei Wang, Kazuo Sakiyama, Kazuo Ohta, *"Non-Full-Active Super-Sbox Analysis: Applications to ECHO and Grøstl"*（ASIACRYPT 2010 (LNCS 6477, pp. 38-55)，2010；库内 slug `sasaki2010nonfull-supersbox`）。
- **原始链接**：https://doi.org/10.1007/978-3-642-17373-8_3
- **关联算法**：`groestl`, `aes`｜分类：`rebound/super-sbox`。
- **严格边界**：Concrete Super-Sbox inbound matching pairs verified on both Grøstl and AES.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes Super-Sbox rebound analysis to non-full-active intermediate states, lowering memory requirements and extending inbound rounds on Grøstl and AES-like permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_sasaki2010nonfull_supersbox`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper sasaki2010nonfull-supersbox`）。
- **实测核心指标**：
  - `groestl_supersbox_ok`: `True`
  - `mantis_inbound_pair_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper sasaki2010nonfull-supersbox
symagent repro-paper sasaki2010nonfull-supersbox --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
