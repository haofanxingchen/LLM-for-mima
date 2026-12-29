---
name: paper-hu2026alternating-moduli-tosc
description: "Paper reproduction playbook for Kai Hu, Gregor Leander, Håvard Raddum, Arne Sandrib, Aleksei Udovenko (2026, hu2026alternating-moduli-tosc) - Cryptanalysis of Two Alternating Moduli Weak PRFs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, LOWMC, POSEIDON2, algebraic, hu2026alternating-moduli-tosc]
---

# 论文复现指南：Cryptanalysis of Two Alternating Moduli Weak PRFs（2026）

## 1. 论文信息与边界声明
- **论文**：Kai Hu, Gregor Leander, Håvard Raddum, Arne Sandrib, Aleksei Udovenko, *"Cryptanalysis of Two Alternating Moduli Weak PRFs"*（IACR ToSC 2026(1)，2026；库内 slug `hu2026alternating-moduli-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.95-118
- **关联算法**：`lowmc`, `poseidon2`｜分类：`algebraic`。
- **严格边界**：ToSC 2026 alternating mod-2/mod-3 weak PRF structural decomposition

## 2. 论文核心要点
- **核心摘要与技术贡献**：Breaks two theory-inspired weak PRF constructions based on alternating mod-2 / mod-3 linear layers using generalized birthday merging and low-degree polynomial conversions.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_hu2026alternating_moduli_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper hu2026alternating-moduli-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `hu2026alternating-moduli-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Alternating mod-2 / mod-3 weak PRF structural degree & collision-space decomposition verified`
  - `metrics`: `{'distinct_mod2_mod3_buckets': 24, 'moduli': [2, 3]}`

## 4. 复现注意事项与易错陷阱
- 严格区分单密钥/相关密钥、标准固定 IV/自由起始及降轮/全轮边界，所有实验均应以确定性种子与参考实现双向校验。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper hu2026alternating-moduli-tosc
symagent repro-paper hu2026alternating-moduli-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
