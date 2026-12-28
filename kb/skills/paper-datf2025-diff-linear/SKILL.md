---
name: paper-datf2025-diff-linear
description: "Paper reproduction playbook for see DOI (2025, curated-2025-datf-differential-linear) - Enhancing the DATF Technique in Differential-Linear Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-C, curated-2025-datf-differential-linear]
---

# 论文复现指南：Enhancing the DATF Technique in Differential-Linear Cryptanalysis（2025）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"Enhancing the DATF Technique in Differential-Linear Cryptanalysis"*（Springer LNCS，2025；分类 `1.1-C`；库内 slug `curated-2025-datf-differential-linear`）。
- **原始链接**：https://doi.org/10.1007/978-981-95-5018-0_12
- **研究领域与目标原语**：差分-线性与连通表分析（Differential-Linear / DLCT / MAC / DATF）｜关联算法：`present`。
- **严格边界**：在 2 轮 PRESENT S 盒上穷举全部 16 个中间轮密钥精确验证键平均 DATF 转移公式与 DDT·DLCT 矩阵乘积一致。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分-线性与连通表分析（Differential-Linear / DLCT / MAC / DATF）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：改进 differential-linear 分析中的 DATF（divide-and-conquer/transition）技术； 可作为差分-线性自动搜索的建模参考。
- **知识库审校注记**：2025；具体算法适用范围待核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_300_datf2025_dl`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper curated-2025-datf-differential-linear`）。
- **实测核心指标**：
  - `datf_key_averaged_markov_exact`: `True`
  - `fixed_key_2r_dlct_F_4`: `-4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **中间连接层与 fresh-key 实证**：经典独立假设 $c_{\text{DL}}=p\cdot q^2$ 在中间轮常出现显著偏差甚至符号抵消，必须结合精确 DLCT/MAC 或多组随机新鲜密钥（fresh keys）直接实证相关性与 z-score。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2025-datf-differential-linear
symagent repro-paper curated-2025-datf-differential-linear --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
