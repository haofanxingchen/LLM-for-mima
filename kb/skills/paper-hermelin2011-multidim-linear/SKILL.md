---
name: paper-hermelin2011-multidim-linear
description: "Paper reproduction playbook for Hermelin Miia, Nyberg Kaisa (2011, crossref-10-3233-978-1-60750-844-1-29) - Linear Cryptanalysis Using Multiple Linear Approximations"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-A, crossref-10-3233-978-1-60750-844-1-29]
---

# 论文复现指南：Linear Cryptanalysis Using Multiple Linear Approximations（2011）

## 1. 论文信息与边界声明
- **论文**：Hermelin Miia, Nyberg Kaisa, *"Linear Cryptanalysis Using Multiple Linear Approximations"*（Cryptology and Information Security Series，2011；分类 `1.1-A`；库内 slug `crossref-10-3233-978-1-60750-844-1-29`）。
- **原始链接**：https://doi.org/10.3233/978-1-60750-844-1-29
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`present`。
- **严格边界**：在 PRESENT 4-bit S 盒完整 LAT 上计算 2 维线性子空间容量并证明严格大于单条线性逼近平方相关度；非 26 轮完整多维线性密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：In this article, the theory of multidimensional linear attacks on block ciphers is developed and the basic attack algorithms and their complexity estimates are presented. As an application, Cho's multidimensional linear distinguisher for the block cipher PRESENT is discussed in detail.
- **知识库审校注记**：Crossref DOI 元数据草稿；已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_248_hermelin_nyberg2011_multilinear`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper crossref-10-3233-978-1-60750-844-1-29`）。
- **实测核心指标**：
  - `best_single_c2`: `0.25`
  - `best_2d_subspace_capacity`: `0.75`
  - `capacity_exceeds_single`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper crossref-10-3233-978-1-60750-844-1-29
symagent repro-paper crossref-10-3233-978-1-60750-844-1-29 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
