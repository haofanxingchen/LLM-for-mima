---
name: paper-cambridge2025-linear-statistics
description: "Paper reproduction playbook for Unknown (2025, crossref-10-1017-9781009607872-005) - Statistics of linear cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-B, crossref-10-1017-9781009607872-005]
---

# 论文复现指南：Statistics of linear cryptanalysis（2025）

## 1. 论文信息与边界声明
- **论文**：Unknown, *"Statistics of linear cryptanalysis"*（Linear Cryptanalysis，2025；分类 `1.1-B`；库内 slug `crossref-10-1017-9781009607872-005`）。
- **原始链接**：https://doi.org/10.1017/9781009607872.005
- **研究领域与目标原语**：线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）｜关联算法：`present`。
- **严格边界**：通过 64 组 N=1024 独立采样实证验证线性逼近经验相关度方差服从 1/N 渐近理论（Matsui 算法统计基础）；属统计模型验证。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **知识库审校注记**：Crossref DOI 元数据草稿；需人工分类与核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_288_linear_statistics2025`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.009s`（命令：`symagent repro-paper crossref-10-1017-9781009607872-005`）。
- **实测核心指标**：
  - `N`: `1024`
  - `trials`: `64`
  - `empirical_corr_variance`: `0.000694`
  - `theoretical_1_over_N`: `0.000977`
  - `variance_ratio`: `0.711`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **Walsh 谱尺度与统计检验样本量**：注意区分全 Walsh 值 $W(a,b)\in[-2^n,2^n]$、偏差 $\varepsilon=W/2^{n+1}$ 与相关度 $c=W/2^n$ 的 2 倍换算；经验相关性检验须控制样本量 $N \gg c^{-2}$ 并检查负对照分布。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper crossref-10-1017-9781009607872-005
symagent repro-paper crossref-10-1017-9781009607872-005 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
