---
name: paper-mendel2007tiger-collision
description: "Paper reproduction playbook for Florian Mendel, Bart Preneel, Vincent Rijmen, Hirotaka Yoshida, Dai Watanabe (2007, mendel2007tiger-collision) - Collision Attack on 19-Round Tiger and Pseudo-Collision on 23-Round Tiger"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TIGER, hash-function-collision, mendel2007tiger-collision]
---

# 论文复现指南：Collision Attack on 19-Round Tiger and Pseudo-Collision on 23-Round Tiger（2007）

## 1. 论文信息与边界声明
- **论文**：Florian Mendel, Bart Preneel, Vincent Rijmen, Hirotaka Yoshida, Dai Watanabe, *"Collision Attack on 19-Round Tiger and Pseudo-Collision on 23-Round Tiger"*（INDOCRYPT 2006 / FSE 2007 (LNCS 4593, pp. 42-55)，2007；库内 slug `mendel2007tiger-collision`）。
- **原始链接**：https://doi.org/10.1007/978-3-540-74619-5_4
- **关联算法**：`tiger`｜分类：`hash-function/collision`。
- **严格边界**：Verification of Tiger key-schedule MSB differential propagation and 1-pass (8r) vs 3-pass (24r) compression diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Constructs a 19/24-round standard-IV collision attack on Tiger-192 (T=2^62) and a 23/24-round near/pseudo-collision (T=2^44) via differential trails and message modification.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch16.py::repro_mendel2007tiger_collision`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper mendel2007tiger-collision`）。
- **实测核心指标**：
  - `ks_msb_diff_word_weights`: `[1, 6, 5, 5, 9, 10, 9, 17]`
  - `1pass_8r_avalanche_bits`: `96`
  - `3pass_24r_avalanche_bits`: `104`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- Tiger-192 采用 64 位小端字、4 张 256×64-bit S 盒与 3 遍（每遍 8 轮，乘数 5/7/9）结构，轮间密钥调度与前馈加减异或组合易写错符号。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper mendel2007tiger-collision
symagent repro-paper mendel2007tiger-collision --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch16.py`、`src/symagent/analysis/paper_repro_suite.py`
