---
name: paper-ayala2025zeroed-out-tosc
description: "Paper reproduction playbook for Irati Manterola Ayala, Håvard Raddum (2025, ayala2025zeroed-out-tosc) - Zeroed Out: Cryptanalysis of Weak PRFs in Alternating Moduli"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, LOWMC, algebraic, ayala2025zeroed-out-tosc]
---

# 论文复现指南：Zeroed Out: Cryptanalysis of Weak PRFs in Alternating Moduli（2025）

## 1. 论文信息与边界声明
- **论文**：Irati Manterola Ayala, Håvard Raddum, *"Zeroed Out: Cryptanalysis of Weak PRFs in Alternating Moduli"*（IACR ToSC 2025(2)，2025；库内 slug `ayala2025zeroed-out-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2025.i2.1-15
- **关联算法**：`lowmc`｜分类：`algebraic`。
- **严格边界**：ToSC 2025 alternating-moduli weak PRF zero-bucket bias check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Mounts linear-algebraic and zero-correlation-style distinguishing and key-recovery attacks against alternating-moduli weak PRFs tailored for MPC.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_ayala2025zeroed_out_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper ayala2025zeroed-out-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `ayala2025zeroed-out-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Alternating-moduli weak PRF zero-bucket distribution & linear-algebraic bias verified`
  - `metrics`: `{'domain_sampled': 64, 'zero_bucket_count': 22, 'uniform_delta': 0.0104}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ayala2025zeroed-out-tosc
symagent repro-paper ayala2025zeroed-out-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
