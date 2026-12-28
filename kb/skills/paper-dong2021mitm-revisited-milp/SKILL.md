---
name: paper-dong2021mitm-revisited-milp
description: "Paper reproduction playbook for Xiaoyang Dong, Jialiang Hua, Siwei Sun, Zheng Li, Xiaoyun Wang, Lei Hu (2021, dong2021mitm-revisited-milp) - Meet-in-the-Middle Attacks Revisited: Investigating Key-Recovery and Preimage Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, PRINCE, AES, rebound-milp, dong2021mitm-revisited-milp]
---

# 论文复现指南：Meet-in-the-Middle Attacks Revisited: Investigating Key-Recovery and Preimage Attacks（2021）

## 1. 论文信息与边界声明
- **论文**：Xiaoyang Dong, Jialiang Hua, Siwei Sun, Zheng Li, Xiaoyun Wang, Lei Hu, *"Meet-in-the-Middle Attacks Revisited: Investigating Key-Recovery and Preimage Attacks"*（CRYPTO 2021 (LNCS 12827, pp. 271-302)，2021；库内 slug `dong2021mitm-revisited-milp`）。
- **原始链接**：https://eprint.iacr.org/2021/427
- **关联算法**：`skinny`, `prince`, `aes`｜分类：`rebound/milp`。
- **严格边界**：Automated CP-SAT/CipherDAG MitM variable partitioning on SKINNY-64 and PRINCE-64.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces a unified MILP framework for automated MitM and rebound preimage/key-recovery search over AES-like permutations, improving attacks on AES-hashing, SKINNY, and Whirlpool.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_dong2021mitm_revisited_milp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.064s`（命令：`symagent repro-paper dong2021mitm-revisited-milp`）。
- **实测核心指标**：
  - `skinny_3r_mitm_ok`: `True`
  - `prince_3r_mitm_ok`: `True`
  - `skinny_match_bits`: `42`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dong2021mitm-revisited-milp
symagent repro-paper dong2021mitm-revisited-milp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
