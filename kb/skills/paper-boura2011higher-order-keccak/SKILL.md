---
name: paper-boura2011higher-order-keccak
description: "Paper reproduction playbook for Christina Boura, Anne Canteaut, Christophe De Cannière (2011, boura2011higher-order-keccak) - Higher-Order Differential Properties of Keccak and Luffa"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SHA3, ASCON, integral-degree-bound, boura2011higher-order-keccak]
---

# 论文复现指南：Higher-Order Differential Properties of Keccak and Luffa（2011）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Anne Canteaut, Christophe De Cannière, *"Higher-Order Differential Properties of Keccak and Luffa"*（FSE 2011 (LNCS 6733, pp. 252-269)，2011；库内 slug `boura2011higher-order-keccak`）。
- **原始链接**：https://eprint.iacr.org/2010/589
- **关联算法**：`sha3`, `ascon`｜分类：`integral/degree-bound`。
- **严格边界**：Exact computation of Boura-Canteaut-De Cannière (BCD11) algebraic degree upper bounds on Keccak-f[1600] and Ascon-p[320].

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves the celebrated BCD11 iterated algebraic degree bound deg(F o G) <= n - (n - deg(F))/gamma for SPN permutations with low-degree S-boxes, directly establishing Keccak zero-sum bounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch18.py::repro_boura2011higher_order_keccak`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper boura2011higher-order-keccak`）。
- **实测核心指标**：
  - `keccak1600_bcd11_deg_r1_to_r12`: `[2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 1408, 1536]`
  - `ascon320_bcd11_deg_r1_to_r12`: `[2, 4, 8, 16, 32, 64, 128, 256, 299, 313, 318, 319]`
  - `bcd11_strictly_beats_trivial_bound`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper boura2011higher-order-keccak
symagent repro-paper boura2011higher-order-keccak --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch18.py`、`src/symagent/analysis/paper_repro_suite.py`
