---
name: paper-masure2023mersenne-ec
description: "Paper reproduction playbook for Loïc Masure, Pierrick Méaux, Thorben Moos, François-Xavier Standaert (2023, masure2023mersenne-ec) - Effective and Efficient Masking with Low Noise Using Small-Mersenne-Prime Ciphers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, AES, ASCON, side-channel-masking, masure2023mersenne-ec]
---

# 论文复现指南：Effective and Efficient Masking with Low Noise Using Small-Mersenne-Prime Ciphers（2023）

## 1. 论文信息与边界声明
- **论文**：Loïc Masure, Pierrick Méaux, Thorben Moos, François-Xavier Standaert, *"Effective and Efficient Masking with Low Noise Using Small-Mersenne-Prime Ciphers"*（EUROCRYPT 2023，2023；库内 slug `masure2023mersenne-ec`）。
- **原始链接**：https://doi.org/10.1007/978-3-031-30634-1_20
- **关联算法**：`poseidon`, `aes`, `ascon`｜分类：`side-channel-masking`。
- **严格边界**：在小梅森素域 F_31 上穷举对比 x^3 非双射与 x^7 严格置换（gcd(7,30)=1）代数性质。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Demonstrates that symmetric primitives designed over small Mersenne prime fields achieve superior masking efficiency and higher physical security order under low-noise leakage models.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_masure2023mersenne`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper masure2023mersenne-ec`）。
- **实测核心指标**：
  - `verified`: `True`
  - `f31_cube_image_size`: `11`
  - `f31_x7_bijective`: `True`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper masure2023mersenne-ec
symagent repro-paper masure2023mersenne-ec --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
