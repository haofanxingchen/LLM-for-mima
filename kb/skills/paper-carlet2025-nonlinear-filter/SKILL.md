---
name: paper-carlet2025-nonlinear-filter
description: "Paper reproduction playbook for Claude Carlet, Palash Sarkar (2025, eprint-2025-160) - The Nonlinear Filter Model of Stream Cipher Redivivus"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-B, eprint-2025-160]
---

# 论文复现指南：The Nonlinear Filter Model of Stream Cipher Redivivus（2025）

## 1. 论文信息与边界声明
- **论文**：Claude Carlet, Palash Sarkar, *"The Nonlinear Filter Model of Stream Cipher Redivivus"*（ePrint 2025/160，2025；分类 `1.1-B`；库内 slug `eprint-2025-160`）。
- **原始链接**：https://eprint.iacr.org/2025/160
- **研究领域与目标原语**：线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）｜关联算法：`present`。
- **严格边界**：构造 8 元平衡 Maiorana-McFarland 非线性滤波布尔函数并经 FWHT 与 Möbius 变换精确验证平衡性（wt=128）、高非线性度（≥112）与高代数次数（≥5）。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `线性、多维线性与零相关密码分析（Linear / Hull / Zero-Correlation / Spectral）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The nonlinear filter model is an old and well understood approach to the design of secure stream ciphers. Extensive research over several decades has shown how to attack stream ciphers based on this model and has identified the required security properties of the Boolean function used as the filtering function to resist such attacks. This led to the problem of constructing Boolean functions which provide adequate security and at the same time are efficient to implement. Unfortunately, over the last two decades no fully satisfactory solutions to this problem appeared in the literature. The lack of good solutions has effectively led to the nonlinear filter model becoming more or less obsolete. This is a big loss to the cryptographic design toolkit, since the great advantages of the nonlinear filter model are its simplicity, well understood security and the potential to provide low cost solutions for hardware oriented stream ciphers. In this paper, we revive the nonlinear filter model by constructing appropriate Boolean functions which provide required security and are also efficient to implement. We put forward concrete suggestions of stream ciphers which are $\kappa$-bit secure against known types of attacks for $\kappa=80$, 128, 160, 192, 224 and 256. For the 80-bit and the 128-bit security levels, the gate count estimates of our proposals compare quite well to the famous ciphers Trivium and Grain-128a respectively, while for the 256-bit security level, we do not know of any other stream cipher design which has such a low gate count.
- **知识库审校注记**：ePrint 搜索自动采集（2026-06-04，keyword=linear/medium）；轮数/复杂度等数值待按原文人工核验。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_290_carlet2025_nonlinear_filter`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2025-160`）。
- **实测核心指标**：
  - `n_vars`: `8`
  - `hamming_weight_balanced_128`: `128`
  - `nonlinearity`: `112`
  - `algebraic_degree`: `5`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **Walsh 谱尺度与统计检验样本量**：注意区分全 Walsh 值 $W(a,b)\in[-2^n,2^n]$、偏差 $\varepsilon=W/2^{n+1}$ 与相关度 $c=W/2^n$ 的 2 倍换算；经验相关性检验须控制样本量 $N \gg c^{-2}$ 并检查负对照分布。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-160
symagent repro-paper eprint-2025-160 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
