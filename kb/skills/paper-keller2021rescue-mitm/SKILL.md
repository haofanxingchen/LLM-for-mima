---
name: paper-keller2021rescue-mitm
description: "Paper reproduction playbook for Nathan Keller, Asaf Rosemarin (2021, keller2021rescue-mitm) - Algebraic Meet-in-the-Middle Cryptanalysis of Round-Reduced Rescue and Rescue-XLIX"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, RESCUE-XLIX, RESCUE-PRIME, 1.1-G, keller2021rescue-mitm]
---

# 论文复现指南：Algebraic Meet-in-the-Middle Cryptanalysis of Round-Reduced Rescue and Rescue-XLIX（2021）

## 1. 论文信息与边界声明
- **论文**：Nathan Keller, Asaf Rosemarin, *"Algebraic Meet-in-the-Middle Cryptanalysis of Round-Reduced Rescue and Rescue-XLIX"*（ASIACRYPT 2021 (LNCS 13091)，2021；库内 slug `keller2021rescue-mitm`）。
- **原始链接**：https://doi.org/10.1007/978-3-030-92068-5_21
- **关联算法**：`rescue-xlix`, `rescue-prime`｜分类：`1.1-G`。
- **严格边界**：Verifies 3-round Rescue-XLIX exact algebraic inversion and full 256-bit state diffusion.

## 2. 论文核心要点
- **核心摘要与技术贡献**：-

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch23.py::repro_keller2021rescue_mitm`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper keller2021rescue-mitm`）。
- **实测核心指标**：
  - `paper_slug`: `keller2021rescue-mitm`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `3-round Rescue-XLIX forward/inverse exact algebra & 256-bit state diffusion verified`
  - `metrics`: `{'avalanche_3r_256': 139}`

## 4. 复现注意事项与易错陷阱
- Rescue-XLIX (ePrint 2020/1143 / Polygon Miden) 在 Goldilocks 素域上每轮交替执行正向幂盒 x^7 与逆向幂盒 x^{1/7} 配 4×4 Cauchy MDS，轮常量须由 SHAKE256 绑定域参数确定性派生以防弱常数攻击。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper keller2021rescue-mitm
symagent repro-paper keller2021rescue-mitm --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch23.py`、`src/symagent/analysis/paper_repro_suite.py`
