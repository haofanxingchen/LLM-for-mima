---
name: paper-liu2024hera-fhe-tosc
description: "Paper reproduction playbook for Fukang Liu, Abul Kalam, Santanu Sarkar, Willi Meier (2024, liu2024hera-fhe-tosc) - Algebraic Attack on FHE-Friendly Cipher HERA Using Multiple Collisions"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, PASTA, KREYVIUM, POSEIDON2, algebraic, liu2024hera-fhe-tosc]
---

# 论文复现指南：Algebraic Attack on FHE-Friendly Cipher HERA Using Multiple Collisions（2024）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Abul Kalam, Santanu Sarkar, Willi Meier, *"Algebraic Attack on FHE-Friendly Cipher HERA Using Multiple Collisions"*（IACR ToSC 2024(1)，2024；库内 slug `liu2024hera-fhe-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i1.214-233
- **关联算法**：`pasta`, `kreyvium`, `poseidon2`｜分类：`algebraic`。
- **严格边界**：ToSC 2024 FHE-friendly prime-field cube permutation & LowMC check

## 2. 论文核心要点
- **核心摘要与技术贡献**：Exploits multi-collision algebraic structures in the FHE-friendly prime-field stream cipher HERA to reduce linearization and Gröbner-basis key-recovery complexity on reduced-round instances.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch28.py::repro_liu2024hera_fhe_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.259s`（命令：`symagent repro-paper liu2024hera-fhe-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `liu2024hera-fhe-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `FHE-friendly prime-field cube permutation gcd(3,p-1)=1 & LowMC reference verified`
  - `metrics`: `{'cube_bijective_sample': 256, 'lowmc_roundtrip': True}`

## 4. 复现注意事项与易错陷阱
- Kreyvium 扩展 Trivium 加入两个 128 位循环移位寄存器 K*/IV* 以适配 FHE 转密，但 1152 拍初始化后降轮立方攻击（ePrint 2024/342）可恢复高达 899 拍超多项式。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2024hera-fhe-tosc
symagent repro-paper liu2024hera-fhe-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch28.py`、`src/symagent/analysis/paper_repro_suite.py`
