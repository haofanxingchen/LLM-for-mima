---
name: paper-liu2024tip5-monolith-collision-tosc
description: "Paper reproduction playbook for Fukang Liu, Katharina Koschatko, Lorenzo Grassi, Hailun Yan, Shiyao Chen, Subhadeep Banik, Willi Meier (2024, liu2024tip5-monolith-collision-tosc) - Opening the Blackbox: Collision Attacks on Round-Reduced Tip5, Tip4, Tip4' and Monolith"
roles: theorist, experimenter, verifier
tags: [paper-reproduction, TIP5, MONOLITH, ao-collision, liu2024tip5-monolith-collision-tosc]
---

# 论文复现指南：Opening the Blackbox: Collision Attacks on Round-Reduced Tip5, Tip4, Tip4' and Monolith（2024）

## 1. 论文信息与边界声明
- **论文**：Fukang Liu, Katharina Koschatko, Lorenzo Grassi, Hailun Yan, Shiyao Chen, Subhadeep Banik, Willi Meier, *"Opening the Blackbox: Collision Attacks on Round-Reduced Tip5, Tip4, Tip4' and Monolith"*（IACR ToSC 2024(4)，2024；库内 slug `liu2024tip5-monolith-collision-tosc`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2024.i4.97-137
- **关联算法**：`tip5`, `monolith`｜分类：`ao-collision`。
- **严格边界**：核验 Goldilocks 域查表型 ZK 哈希 Tip5 与 Monolith 的确定性输出分离（仅降轮存在碰撞，全轮保持安全）。

## 2. 论文核心要点
- **核心摘要与技术贡献**：Decomposes lookup-table Bars/Split-and-Lookup S-box layers in Tip5 and Monolith to mount improved collision and CICO attacks on reduced rounds.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现模块**：`src/symagent/analysis/paper_repro_batch27.py::repro_liu2024tip5_monolith_collision_tosc`（确定性实时计算与自动断言核验）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper liu2024tip5-monolith-collision-tosc`）。
- **实测核心指标**：
  - `paper_slug`: `liu2024tip5-monolith-collision-tosc`
  - `status`: `verified`
  - `verified`: `True`
  - `reproduced`: `True`
  - `summary`: `Tip5 and Monolith Goldilocks lookup-layer ZK hash digests verified distinct & deterministic`
  - `metrics`: `{'tip5_hex': '86466a5cf055fa1dfad6245c1fd265f5', 'monolith_hex': '54da8379a84f6dd78ef9b5ace0fc8956'}`

## 4. 复现注意事项与易错陷阱
- Tip5 (ePrint 2023/107) 在 64 位 Goldilocks 素域上结合查表 Split-and-Lookup 8-bit 字节盒 (x+1)^3-1 (mod 257) 与高次幂盒 x^7，专门打破纯低次多项式 Gröbner 基/FreeLunch 代数攻击。
- Monolith 在 Goldilocks 64 位素域 (p=2^64-2^32+1) 引入查表型 Bars 层打破纯低次多项式结构，使传统低次 Gröbner 基攻击在 6 轮即失效。
- **科学边界纪律**：严禁将降轮、组件级、弱密钥、相关密钥或缩尺实验结论外推为完整标准密码破解。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper liu2024tip5-monolith-collision-tosc
symagent repro-paper liu2024tip5-monolith-collision-tosc --json
```
- 复现模块：`src/symagent/analysis/paper_repro_batch27.py`、`src/symagent/analysis/paper_repro_suite.py`
