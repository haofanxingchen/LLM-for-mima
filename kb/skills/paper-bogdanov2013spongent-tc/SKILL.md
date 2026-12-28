---
name: paper-bogdanov2013spongent-tc
description: "Paper reproduction playbook for Andrey Bogdanov, Miroslav Knežević, Gregor Leander, Deniz Toz, Kerem Varıcı, Ingrid Verbauwhede (2013, bogdanov2013spongent-tc) - SPONGENT: The Design Space of Lightweight Cryptographic Hashing"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, SPONGENT, lightweight-hash-linear-zero-sum, bogdanov2013spongent-tc]
---

# 论文复现指南：SPONGENT: The Design Space of Lightweight Cryptographic Hashing（2013）

## 1. 论文信息与边界声明
- **论文**：Andrey Bogdanov, Miroslav Knežević, Gregor Leander, Deniz Toz, Kerem Varıcı, Ingrid Verbauwhede, *"SPONGENT: The Design Space of Lightweight Cryptographic Hashing"*（IEEE Transactions on Computers 62(10), pp. 2041-2053，2013；库内 slug `bogdanov2013spongent-tc`）。
- **原始链接**：https://doi.org/10.1109/TC.2012.196
- **关联算法**：`spongent`｜分类：`lightweight-hash/linear-zero-sum`。
- **严格边界**：SPONGENT-88 1r/2r CP-SAT linear trail bounds, 1-round 4-bit cube exact zero-sum check, and Spongent-pi[160] diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：Full journal treatment of the SPONGENT lightweight hash family with comprehensive security analysis covering 18-round zero-sum partitions, 23-round linear distinguishers, and rebound collision bounds across all state sizes.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch15.py::repro_bogdanov2013spongent_tc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`2.206s`（命令：`symagent repro-paper bogdanov2013spongent-tc`）。
- **实测核心指标**：
  - `spongent88_1r_linear_log2`: `-1.0`
  - `spongent88_2r_linear_log2`: `-2.0`
  - `1r_4bit_cube_zero_sum_exact`: `True`
  - `pi160_1bit_avalanche_hamming`: `73`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- SPONGENT-88/160 左侧注入 lCounter、右侧注入按位反转后的 lCounter，且 pLayer 对最高位 b-1 固定映射至 b-1；不可把 PRESENT-64 的 64 位 pLayer 直接套用到 88/160 位状态。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper bogdanov2013spongent-tc
symagent repro-paper bogdanov2013spongent-tc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch15.py`、`src/symagent/analysis/paper_repro_suite.py`
