---
name: paper-balon2025mid-psquare-tches
description: "Paper reproduction playbook for Brieuc Balon, Lorenzo Grassi, Pierrick Méaux, Thorben Moos, François-Xavier Standaert, Matthias Johann Steiner (2025, balon2025mid-psquare-tches) - mid-pSquare: Leveraging the Strong Side-Channel Security of Prime-Field Masking in Software"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, RESCUE-PRIME, AES, side-channel-masking, balon2025mid-psquare-tches]
---

# 论文复现指南：mid-pSquare: Leveraging the Strong Side-Channel Security of Prime-Field Masking in Software（2025）

## 1. 论文信息与边界声明
- **论文**：Brieuc Balon, Lorenzo Grassi, Pierrick Méaux, Thorben Moos, François-Xavier Standaert, Matthias Johann Steiner, *"mid-pSquare: Leveraging the Strong Side-Channel Security of Prime-Field Masking in Software"*（IACR TCHES 2025(4)，2025；库内 slug `balon2025mid-psquare-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2025.i4.486-519
- **关联算法**：`poseidon`, `rescue-prime`, `aes`｜分类：`side-channel-masking`。
- **严格边界**：在素域 F_257 上实证 2 份额算术掩码平方运算 128 组随机抽样 100% 代数重构准确。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Introduces mid-pSquare software masking over prime fields, exploiting quadratic algebraic structure and arithmetic masking to achieve stronger physical noise amplification than Boolean masking.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch32.py::_repro_balon2025mid_psquare`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper balon2025mid-psquare-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `prime_field_p257_masked_square_128_trials_exact`: `True`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper balon2025mid-psquare-tches
symagent repro-paper balon2025mid-psquare-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch32.py`、`src/symagent/analysis/paper_repro_suite.py`
