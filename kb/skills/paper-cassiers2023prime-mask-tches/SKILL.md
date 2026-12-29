---
name: paper-cassiers2023prime-mask-tches
description: "Paper reproduction playbook for Gaëtan Cassiers, Loïc Masure, Charles Momin, Thorben Moos, François-Xavier Standaert (2023, cassiers2023prime-mask-tches) - Prime-Field Masking in Hardware and its Soundness against Low-Noise SCA Attacks"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, AES, POSEIDON, RESCUE-PRIME, side-channel-masking, cassiers2023prime-mask-tches]
---

# 论文复现指南：Prime-Field Masking in Hardware and its Soundness against Low-Noise SCA Attacks（2023）

## 1. 论文信息与边界声明
- **论文**：Gaëtan Cassiers, Loïc Masure, Charles Momin, Thorben Moos, François-Xavier Standaert, *"Prime-Field Masking in Hardware and its Soundness against Low-Noise SCA Attacks"*（IACR TCHES 2023(2)，2023；库内 slug `cassiers2023prime-mask-tches`）。
- **原始链接**：https://doi.org/10.46586/tches.v2023.i2.482-518
- **关联算法**：`aes`, `poseidon`, `rescue-prime`｜分类：`side-channel-masking`。
- **严格边界**：在素域 F_257 上验证 2 份额算术掩码乘法 64 组随机抽样 100% 模正确性。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Evaluates arithmetic prime-field masking gadgets in hardware and analyzes their security degradation in low-noise side-channel environments compared to Boolean masking.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_cassiers2023prime_mask`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper cassiers2023prime-mask-tches`）。
- **实测核心指标**：
  - `verified`: `True`
  - `prime_p`: `257`
  - `arithmetic_masked_mul_trials`: `64`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper cassiers2023prime-mask-tches
symagent repro-paper cassiers2023prime-mask-tches --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
