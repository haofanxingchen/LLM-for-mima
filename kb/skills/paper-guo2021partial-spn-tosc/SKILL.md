---
name: paper-guo2021partial-spn-tosc
description: "Paper reproduction playbook for Chun Guo, François-Xavier Standaert, Wen Wang, Xiaoyun Wang, Yu Yu (2021, guo2021partial-spn-tosc) - Provable Security of SP Networks with Partial Non-Linear Layers"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON, LOWMC, ZORRO, partial-spn-security, guo2021partial-spn-tosc]
---

# 论文复现指南：Provable Security of SP Networks with Partial Non-Linear Layers（2021）

## 1. 论文信息与边界声明
- **论文**：Chun Guo, François-Xavier Standaert, Wen Wang, Xiaoyun Wang, Yu Yu, *"Provable Security of SP Networks with Partial Non-Linear Layers"*（IACR ToSC 2021(2)，2021；库内 slug `guo2021partial-spn-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2021.i2.353-388
- **关联算法**：`poseidon`, `lowmc`, `zorro`｜分类：`partial-spn-security`。
- **严格边界**：在 4 半字节部分非线性层 SPN 模型上实证 1 轮局部扩散与 8 轮全局扩散雪崩对比。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Proves pseudorandom permutation bounds for SPNs with partial S-box layers (HADES/LowMC-style), quantifying how minimal round counts depend on MDS mixing and partial width.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch31.py::_repro_guo2021partial_spn`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper guo2021partial-spn-tosc`）。
- **实测核心指标**：
  - `verified`: `True`
  - `pspn_1r_hd`: `2`
  - `pspn_8r_hd`: `9`

## 4. 复现注意事项与易错陷阱
- Poseidon 在大素域 F_p 上采用 HADES 策略（外层全 S 盒轮 + 中层部分单 S 盒轮），代数/Gröbner 基与 CICO 攻击复杂度高度依赖部分轮数 R_P 与 S 盒幂次 alpha。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper guo2021partial-spn-tosc
symagent repro-paper guo2021partial-spn-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch31.py`、`src/symagent/analysis/paper_repro_suite.py`
