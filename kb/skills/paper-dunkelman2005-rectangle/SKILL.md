---
name: paper-dunkelman2005-rectangle
description: "Paper reproduction playbook for Orr Dunkelman, Nathan Keller, Adi Shamir (2005, dunkelman2005rectangle) - Related-Key Rectangle Attacks on Reduced Versions of SHACAL-1 and AES-192"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, PRESENT, 1.1-D, dunkelman2005rectangle]
---

# 论文复现指南：Related-Key Rectangle Attacks on Reduced Versions of SHACAL-1 and AES-192（2005）

## 1. 论文信息与边界声明
- **论文**：Orr Dunkelman, Nathan Keller, Adi Shamir, *"Related-Key Rectangle Attacks on Reduced Versions of SHACAL-1 and AES-192"*（FSE 2005，2005；分类 `1.1-D`；库内 slug `dunkelman2005rectangle`）。
- **原始链接**：https://doi.org/10.1007/11502760_25
- **研究领域与目标原语**：回旋镖、矩形与四点连通表分析（Boomerang / Rectangle / BCT / Impossible Boomerang）｜关联算法：`aes, present`。
- **严格边界**：核验 AES-192 FIPS-197 官方测试向量并在 PRESENT S 盒上定量验证矩形攻击多中间差分聚类增益 p̂² > p_best²；不含 SHACAL-1/AES-192 完整相关密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `回旋镖、矩形与四点连通表分析（Boomerang / Rectangle / BCT / Impossible Boomerang）`，针对 `aes, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_305_dunkelman2005_rectangle`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper dunkelman2005rectangle`）。
- **实测核心指标**：
  - `aes192_fips197_kat_ok`: `True`
  - `rectangle_p_hat_sq`: `0.25`
  - `single_trail_p_sq`: `0.0625`
  - `rectangle_clustering_gain`: `4.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **开关效应与四元组相容性**：回旋镖/矩形攻击中间交界处存在强烈的梯子开关与 S 盒 BCT/四点（4-wise）相关性，不可简单将上下特征概率平方相乘；且须防范不相容轨迹导致的概率归零陷阱。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper dunkelman2005rectangle
symagent repro-paper dunkelman2005rectangle --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
