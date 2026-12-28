---
name: paper-bao2020mitm-preimage-milp
description: "Paper reproduction playbook for Zhenzhen Bao, Jian Guo, Eik List (2020, bao2020mitm-preimage-milp) - Extended Preimage Attacks on Low-Complexity Hash Functions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, PHOTON, PRESENT, rebound-milp, bao2020mitm-preimage-milp]
---

# 论文复现指南：Extended Preimage Attacks on Low-Complexity Hash Functions（2020）

## 1. 论文信息与边界声明
- **论文**：Zhenzhen Bao, Jian Guo, Eik List, *"Extended Preimage Attacks on Low-Complexity Hash Functions"*（ASIACRYPT 2020 (LNCS 12491, pp. 221-252)，2020；库内 slug `bao2020mitm-preimage-milp`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-64834-3_8
- **关联算法**：`aes`, `photon`, `present`｜分类：`rebound/milp`。
- **严格边界**：AES 6-round rebound complexity model paired with automated PRESENT 3-round CipherDAG MitM dependency analysis.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Develops automated MILP models for MitM and rebound preimage attacks on AES-like hashing modes including Haraka, PHOTON, and Whirlpool-style permutations.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_bao2020mitm_preimage_milp`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.041s`（命令：`symagent repro-paper bao2020mitm-preimage-milp`）。
- **实测核心指标**：
  - `aes_6r_rebound_verified`: `True`
  - `present_3r_mitm_verified`: `True`
  - `present_mitm_forward_nodes`: `3`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bao2020mitm-preimage-milp
symagent repro-paper bao2020mitm-preimage-milp --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
