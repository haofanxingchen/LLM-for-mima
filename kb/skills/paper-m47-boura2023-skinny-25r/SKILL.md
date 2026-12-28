---
name: paper-m47-boura2023-skinny-25r
description: "Paper reproduction playbook for Christina Boura, Patrick Derbez, Margot Funk (2023, m47-boura2023-skinny-25r-sk) - Differential Meet-in-the-Middle Cryptanalysis (25-Round Single-Key SKINNY-128-384)"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SKINNY, 2.1-differential-mitm, m47-boura2023-skinny-25r-sk]
---

# 论文复现指南：Differential Meet-in-the-Middle Cryptanalysis (25-Round Single-Key SKINNY-128-384)（2023）

## 1. 论文信息与边界声明
- **论文**：Christina Boura, Patrick Derbez, Margot Funk, *"Differential Meet-in-the-Middle Cryptanalysis (25-Round Single-Key SKINNY-128-384)"*（CRYPTO 2023 / ePrint 2023/1068，2023；分类 `2.1-differential-mitm`；库内 slug `m47-boura2023-skinny-25r-sk`）。
- **原始链接**：https://eprint.iacr.org/2023/1068
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`skinny`。
- **知识库关联攻击基准**：SKINNY-128/384 differential-mitm (25/56r)。
- **严格边界**：运行 SKINNY 4 轮单密钥截断差分搜索并核验 SKINNY-64/128 官方向量；不含 25 轮 SKINNY-128-384 完整差分 MITM 攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `skinny` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Advances single-key cryptanalysis of SKINNY-128-384 to 25/56 rounds via the differential meet-in-the-middle framework.
- **关键攻击指标（SKINNY-128/384）**：类型 `differential-mitm`，攻击/区分轮数 `25/56`，时间 $2^{373.2}$，数据 $2^{120.0}$，内存 $2^{128.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_451_m47_boura2023_skinny25r`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.022s`（命令：`symagent repro-paper m47-boura2023-skinny-25r-sk`）。
- **实测核心指标**：
  - `skinny_4r_trunc_diff_ok`: `True`
  - `skinny_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **SKINNY Tweakey 线性编排与稀疏扩散**：SKINNY MixColumns 分支数仅为 2（显著低于 MDS），Tweakey 按单元置换与 LFSR 线性更新；单密钥（SK）与相关 Tweakey（RTK）轮数口径必须严格隔离。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-boura2023-skinny-25r-sk
symagent repro-paper m47-boura2023-skinny-25r-sk --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
