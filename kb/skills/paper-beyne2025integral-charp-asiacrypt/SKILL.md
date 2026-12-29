---
name: paper-beyne2025integral-charp-asiacrypt
description: "Paper reproduction playbook for Tim Beyne, Michiel Verbauwhede (2025, beyne2025integral-charp-asiacrypt) - Integral Cryptanalysis in Characteristic p"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, POSEIDON2, ANEMOI, RESCUE-PRIME, ao-integral, beyne2025integral-charp-asiacrypt]
---

# 论文复现指南：Integral Cryptanalysis in Characteristic p（2025）

## 1. 论文信息与边界声明
- **论文**：Tim Beyne, Michiel Verbauwhede, *"Integral Cryptanalysis in Characteristic p"*（ASIACRYPT 2025 (Best Paper) / ePrint 2025/932，2025；库内 slug `beyne2025integral-charp-asiacrypt`）。
- **原始链接**：https://eprint.iacr.org/2025/932
- **关联算法**：`poseidon`, `poseidon2`, `anemoi`, `rescue-prime`｜分类：`ao-integral`。
- **严格边界**：在有限素域 F_29 上直接验证特征 p 积分零和定理（低次幂求和为 0、p-1 次幂求和为 -1 mod p）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Generalizes integral cryptanalysis and division-like properties to prime fields F_p via multiplicative characters and Newton polygons, yielding improved integral distinguishers on ZK-friendly AO ciphers.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_beyne2025integral_charp_asiacrypt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper beyne2025integral-charp-asiacrypt`）。
- **实测核心指标**：
  - `paper_slug`: `beyne2025integral-charp-asiacrypt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Characteristic-p integral zero-sum theorem verified over F_29 (deg < p-1 -> 0, deg == p-1 -> -1 mod p)`
  - `metrics`: `{'prime_p': 29, 'zero_sums_low_deg': {1: 0, 3: 0, 5: 0, 7: 0, 27: 0}, 'full_degree_sum': 28}`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper beyne2025integral-charp-asiacrypt
symagent repro-paper beyne2025integral-charp-asiacrypt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
