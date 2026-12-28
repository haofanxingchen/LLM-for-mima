---
name: paper-biham1999skipjack-impossible
description: "Paper reproduction playbook for Eli Biham, Alex Biryukov, Adi Shamir (1999, biham1999skipjack-impossible) - Cryptanalysis of Skipjack Reduced to 31 Rounds Using Impossible Differentials"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SKIPJACK, impossible-differential-landmark, biham1999skipjack-impossible]
---

# 论文复现指南：Cryptanalysis of Skipjack Reduced to 31 Rounds Using Impossible Differentials（1999）

## 1. 论文信息与边界声明
- **论文**：Eli Biham, Alex Biryukov, Adi Shamir, *"Cryptanalysis of Skipjack Reduced to 31 Rounds Using Impossible Differentials"*（EUROCRYPT 1999 (LNCS 1592, pp. 12-23)，1999；库内 slug `biham1999skipjack-impossible`）。
- **原始链接**：https://doi.org/10.1007/3-540-48910-X_2
- **关联算法**：`skipjack`｜分类：`impossible-differential/landmark`。
- **严格边界**：Skipjack NIST FIPS 185 KAT + live deterministic proof of Biham-Biryukov-Shamir's exact 24-round miss-in-the-middle contradiction (12r forward w4=0 vs 12r backward w4!=0).

## 2. 论文核心要点
- **核心摘要与技术贡献**：Landmark EUROCRYPT 1999 paper introducing Impossible Differential Cryptanalysis (miss-in-the-middle) and breaking 31 out of 32 rounds of NSA's Skipjack via a 24-round impossible differential across its Rule A/B transition.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_biham1999skipjack_impossible`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.011s`（命令：`symagent repro-paper biham1999skipjack-impossible`）。
- **实测核心指标**：
  - `nist_kat_match`: `True`
  - `forward_12r_w4_zero_prob1`: `256/256`
  - `backward_12r_w4_nonzero_prob1`: `256/256`
  - `contradiction_24r_impossible_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Skipjack 32 轮按 8A-8B-8A-8B 非对称切换 Rule A 与 Rule B，且 G 置换为 4 轮 8-bit F-table Feistel；Biham-Biryukov-Shamir 31 轮不可能差分利用的正是 A/B 切换结构。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper biham1999skipjack-impossible
symagent repro-paper biham1999skipjack-impossible --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
