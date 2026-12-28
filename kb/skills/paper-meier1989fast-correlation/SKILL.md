---
name: paper-meier1989fast-correlation
description: "Paper reproduction playbook for Willi Meier, Othmar Staffelbach (1989, meier1989fast-correlation) - Fast Correlation Attacks on Certain Stream Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-V1, SNOW-2, 1.2-B, meier1989fast-correlation]
---

# 论文复现指南：Fast Correlation Attacks on Certain Stream Ciphers（1989）

## 1. 论文信息与边界声明
- **论文**：Willi Meier, Othmar Staffelbach, *"Fast Correlation Attacks on Certain Stream Ciphers"*（Journal of Cryptology 1989 / EUROCRYPT 1988，1989；库内 slug `meier1989fast-correlation`）。
- **原始链接**：https://doi.org/10.1007/BF02252874
- **关联算法**：`grain-v1`, `snow-2`｜分类：`1.2-B`。
- **严格边界**：Live Meier-Staffelbach iterative LLR belief-propagation fast correlation recovery of a 15-bit trinomial LFSR under 15% crossover noise.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Pioneers iterative parity-check decoding (fast correlation attacks) for recovering LFSR initial states from noisy nonlinear combiner keystreams in sub-exhaustive time.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch20.py::repro_meier1989fast_correlation`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.048s`（命令：`symagent repro-paper meier1989fast-correlation`）。
- **实测核心指标**：
  - `method`: `meier-staffelbach-fast-correlation`
  - `lfsr_bits`: `15`
  - `polynomial`: `x^15 + x + 1`
  - `noise_prob`: `0.15`
  - `keystream_bits`: `600`
  - `parity_checks_used`: `2535`
  - `initial_bit_errors`: `91`
  - `post_decoding_bit_errors`: `0`
  - `recovered_exact`: `True`
  - `verified`: `True`
  - `elapsed_seconds`: `0.0481`

## 4. 复现注意事项与易错陷阱
- Grain v1 (eSTREAM 硬件胜出者) 同步迭代 80 位 LFSR 与 80 位 NFSR 并经 5 变量过滤函数 h(x) 输出，须执行 160 拍预热（输出反馈回 LFSR/NFSR）后才输出正式密钥流。
- SNOW 2.0 在 GF(2^32) 上迭代 16 级 LFSR（生成元 alpha 对应多字节乘法表）并通过含 AES S 盒的 2 寄存器 FSM 输出密钥流，区分线性掩码需计入 FSM 模加进位。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper meier1989fast-correlation
symagent repro-paper meier1989fast-correlation --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch20.py`、`src/symagent/analysis/paper_repro_suite.py`
