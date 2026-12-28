---
name: paper-ashur2022rescue-prime-opt
description: "Paper reproduction playbook for Tomer Ashur, Al Kindi, Willi Meier, Alan Szepieniec, Bobbin Threadbare (2022, ashur2022rescue-prime-opt) - Rescue-Prime Optimized & Rescue-XLIX Over 64-Bit Goldilocks Prime Field for STARKs"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RESCUE-XLIX, RESCUE-PRIME, 1.3-F, ashur2022rescue-prime-opt]
---

# 论文复现指南：Rescue-Prime Optimized & Rescue-XLIX Over 64-Bit Goldilocks Prime Field for STARKs（2022）

## 1. 论文信息与边界声明
- **论文**：Tomer Ashur, Al Kindi, Willi Meier, Alan Szepieniec, Bobbin Threadbare, *"Rescue-Prime Optimized & Rescue-XLIX Over 64-Bit Goldilocks Prime Field for STARKs"*（IACR ePrint 2022/1577，2022；库内 slug `ashur2022rescue-prime-opt`）。
- **原始链接**：https://eprint.iacr.org/2022/1577
- **关联算法**：`rescue-xlix`, `rescue-prime`｜分类：`1.3-F`。
- **严格边界**：Verifies exact bijectivity of 7-round Goldilocks Rescue-XLIX permutation and STARK sponge output.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_ashur2022rescue_prime_opt`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper ashur2022rescue-prime-opt`）。
- **实测核心指标**：
  - `paper_slug`: `ashur2022rescue-prime-opt`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Rescue-XLIX Goldilocks-7 exact bijective permutation & STARK sponge verified`
  - `metrics`: `{'digest_empty_prefix': 'bb86f4025cedb9e2'}`

## 4. 复现注意事项与易错陷阱
- Rescue-XLIX (ePrint 2020/1143 / Polygon Miden) 在 Goldilocks 素域上每轮交替执行正向幂盒 x^7 与逆向幂盒 x^{1/7} 配 4×4 Cauchy MDS，轮常量须由 SHAKE256 绑定域参数确定性派生以防弱常数攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper ashur2022rescue-prime-opt
symagent repro-paper ashur2022rescue-prime-opt --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
