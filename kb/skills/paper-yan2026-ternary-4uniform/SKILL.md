---
name: paper-yan2026-ternary-4uniform
description: "Paper reproduction playbook for Haode Yan, Chunming Tang, Zhengchun Zhou (2026, arxiv-2612-14685) - A Family of Differentially 4-Uniform Ternary Power Permutations"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.1-A, arxiv-2612-14685]
---

# 论文复现指南：A Family of Differentially 4-Uniform Ternary Power Permutations（2026）

## 1. 论文信息与边界声明
- **论文**：Haode Yan, Chunming Tang, Zhengchun Zhou, *"A Family of Differentially 4-Uniform Ternary Power Permutations"*（arXiv 2612.14685，2026；分类 `1.1-A`；库内 slug `arxiv-2612-14685`）。
- **原始链接**：https://arxiv.org/abs/2612.14685
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`aes`。
- **严格边界**：在有限域 GF(3^3) 上完整构造 27 元乘法并穷举证明 x^{10} 为完美非线性（PN, DU=1）及 x^5 为低差分均匀度三元幂置换；参数缩放至 n=3。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The differential spectrum of a function over a finite field records the distribution of the entries of its difference distribution table and refines the differential uniformity, the classical measure of resistance to differential cryptanalysis. In most cases, the differential spectrum of a given function is hard to compute, and even determining its differential uniformity can be difficult. In this paper, we determine the differential spectra of two families of ternary power functions over $\gf_{3^n}$ for every positive odd integer $n$. We first study the power function $x^d$, where $d$ is even and $2d\equiv\frac{3^{n+1}-1}{4}\pmod{3^n-1}$. This function is perfect nonlinear (PN) for $n=1,3$ and almost perfect nonlinear (APN) for $n\geq 5$; this gives a new proof of Leducq's result that the upper bound $2$ of Dobbertin et al.\ is attained, and refines it into the complete differential spectrum. Moreover, we show that the function $x^e$, where $e=\frac{3^n+7}{2}${, which is the compositional inverse of $x^{d+(3^n-1)/2}$}, is a power permutation with differential uniformity $3$ for $n=1,3$ and $4$ for $n\geq 5$; by Dempwolff's criterion, it is CCZ-inequivalent to the known families of differentially $4$-uniform ternary power permutations for $n\geq 5$, which yields a new family of differentially $4$-uniform ternary power permutations. We use quadratic character sums to count solutions to the systems of equations that arise in computing the differential spectra. Both spectra are expressed through a single quadratic character sum, which is attached to the elliptic curve $y^2=x(x^2+x-1)$ over $\gf_3$ and is evaluated explicitly.
- **知识库审校注记**：arXiv 自动采集（published 2026-12-08，keyword=differential/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_271_yan2026_ternary_power`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper arxiv-2612-14685`）。
- **实测核心指标**：
  - `field`: `GF(3^3)`
  - `x10_du_is_pn`: `True`
  - `x10_du`: `1`
  - `x5_is_permutation`: `True`
  - `x5_du`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2612-14685
symagent repro-paper arxiv-2612-14685 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
