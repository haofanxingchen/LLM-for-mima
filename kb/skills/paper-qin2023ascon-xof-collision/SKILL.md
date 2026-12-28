---
name: paper-qin2023ascon-xof-collision
description: "Paper reproduction playbook for Lingyue Qin, Jialiang Hua, Xiaoyang Dong, Hailun Yan, Xiaoyun Wang (2023, qin2023ascon-xof-collision) - Improved Collision and Preimage Cryptanalysis of Round-Reduced Ascon-Hash and Ascon-Xof"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, ASCON-XOF, 1.3-H, qin2023ascon-xof-collision]
---

# 论文复现指南：Improved Collision and Preimage Cryptanalysis of Round-Reduced Ascon-Hash and Ascon-Xof（2023）

## 1. 论文信息与边界声明
- **论文**：Lingyue Qin, Jialiang Hua, Xiaoyang Dong, Hailun Yan, Xiaoyun Wang, *"Improved Collision and Preimage Cryptanalysis of Round-Reduced Ascon-Hash and Ascon-Xof"*（ASIACRYPT 2023 / ePrint 2023/1262，2023；库内 slug `qin2023ascon-xof-collision`）。
- **原始链接**：https://eprint.iacr.org/2023/1262
- **关联算法**：`ascon-xof`｜分类：`1.3-H`。
- **严格边界**：Measures 1-bit rate-lane avalanche diffusion progression across 1, 2, 3, and 12 rounds of NIST SP 800-232 Ascon-p[12].

## 2. 论文核心要点
- **核心摘要与技术贡献**：Pushes collision and preimage attacks on round-reduced Ascon-Hash and Ascon-Xof up to 4/12 rounds (quantum/classical) using MILP-aided differential and linear-structure techniques.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch21.py::repro_qin2023ascon_xof_collision`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper qin2023ascon-xof-collision`）。
- **实测核心指标**：
  - `avalanche_320b_by_rounds`: `{'rounds_1': 9, 'rounds_2': 57, 'rounds_3': 159, 'rounds_12': 165}`
  - `full_12r_saturated`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- NIST SP 800-232 (2025) 正式版 Ascon-XOF128 与 Ascon-Hash256 改用小端字节序（padding 字节 0x01，IV 分别为 0x0000080000cc0003 与 0x0000080100cc0002），严禁与旧版大端 Ascon v1.2 混用。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper qin2023ascon-xof-collision
symagent repro-paper qin2023ascon-xof-collision --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch21.py`、`src/symagent/analysis/paper_repro_suite.py`
