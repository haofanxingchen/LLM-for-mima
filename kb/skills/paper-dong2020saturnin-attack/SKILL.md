---
name: paper-dong2020saturnin-attack
description: "Paper reproduction playbook for Xiaoyang Dong, Jialiang Hua, Siwei Sun, Zheng Li, Xiaoyun Wang, Lei Hu (2020, dong2020saturnin-attack) - Quantum and Classical Cryptanalysis of Round-Reduced Saturnin"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SATURNIN, 2.3-D, dong2020saturnin-attack]
---

# 论文复现指南：Quantum and Classical Cryptanalysis of Round-Reduced Saturnin（2020）

## 1. 论文信息与边界声明
- **论文**：Xiaoyang Dong, Jialiang Hua, Siwei Sun, Zheng Li, Xiaoyun Wang, Lei Hu, *"Quantum and Classical Cryptanalysis of Round-Reduced Saturnin"*（IACR ToSC 2020(4), pp. 42-69，2020；库内 slug `dong2020saturnin-attack`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2020.i4.42-69
- **关联算法**：`saturnin`｜分类：`2.3-D`。
- **严格边界**：Evaluates Saturnin-256 NIST Category-5 Grover quantum security and reduced (2sr) vs full (10sr) avalanche diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Presents classical and quantum rectangle, boomerang, and integral/division-property attacks on reduced-round Saturnin-256 reaching up to 7 super-rounds (14 out of 20 rounds) in the single-key model.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch19.py::repro_dong2020saturnin_attack`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.014s`（命令：`symagent repro-paper dong2020saturnin-attack`）。
- **实测核心指标**：
  - `nist_pq_category`: `5`
  - `grover_t_gates_log2`: `145.56`
  - `avalanche_2sr_bits`: `127`
  - `avalanche_10sr_bits`: `120`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dong2020saturnin-attack
symagent repro-paper dong2020saturnin-attack --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch19.py`、`src/symagent/analysis/paper_repro_suite.py`
