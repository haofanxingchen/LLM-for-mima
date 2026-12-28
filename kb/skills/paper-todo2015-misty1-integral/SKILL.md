---
name: paper-todo2015-misty1-integral
description: "Paper reproduction playbook for Yosuke Todo (2015, todo2015misty1-integral) - Integral Cryptanalysis on Full MISTY1"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, KASUMI, 1.1-D, todo2015misty1-integral]
---

# 论文复现指南：Integral Cryptanalysis on Full MISTY1（2015）

## 1. 论文信息与边界声明
- **论文**：Yosuke Todo, *"Integral Cryptanalysis on Full MISTY1"*（CRYPTO 2015 (Best Paper Award, LNCS 9215, pp. 413-432)，2015；库内 slug `todo2015misty1-integral`）。
- **原始链接**：https://eprint.iacr.org/2015/728
- **关联算法**：`kasumi`｜分类：`1.1/D`。
- **严格边界**：严格边界：通过快速 Möbius 变换精确验证 MISTY 家族 7 位 S7 盒代数次数 deg=3 及全立方零和积分性质，不含完整 8 轮 MISTY1 2^63.58 数据密钥恢复。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Applies the division property to construct a 6-round integral distinguisher for MISTY1 and mounts the first key-recovery attack on the full 8-round MISTY1 with all 5 FL layers (data 2^63.58, time 2^69.5).

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch14.py::_repro_500_todo2015_misty1`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper todo2015misty1-integral`）。
- **实测核心指标**：
  - `s7_exact_anf_degree`: `3`
  - `s7_full_cube_xor_zero`: `True`
  - `degree_bound_enables_division`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- KASUMI 的 S7/S9 与 MISTY1 不同，FI 内 KI1(7bit)/KI2(9bit) 异或位置与奇偶轮 FL/FO 顺序极易写反；全 8 轮实用攻破仅成立在 4 相关密钥三明治模型下，不可混同为单密钥攻破。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper todo2015misty1-integral
symagent repro-paper todo2015misty1-integral --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch14.py`、`src/symagent/analysis/paper_repro_suite.py`
