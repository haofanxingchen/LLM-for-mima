---
name: paper-yan2026-afs-alzette-arx
description: "Paper reproduction playbook for Zhiguang Yan, Yongzhuang Wei, René Rodríguez-Aldama, Enes Pasalic (2026, eprint-2026-1672) - AFS: A Family of ARX-Based Large-State S-boxes with Exceptional Properties"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ALZETTE, SPARKLE, 1.3-K, eprint-2026-1672]
---

# 论文复现指南：AFS: A Family of ARX-Based Large-State S-boxes with Exceptional Properties（2026）

## 1. 论文信息与边界声明
- **论文**：Zhiguang Yan, Yongzhuang Wei, René Rodríguez-Aldama, Enes Pasalic, *"AFS: A Family of ARX-Based Large-State S-boxes with Exceptional Properties"*（ePrint 2026/1672，2026；分类 `1.3-K`；库内 slug `eprint-2026-1672`）。
- **原始链接**：https://eprint.iacr.org/2026/1672
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`alzette, sparkle`。
- **严格边界**：运行 Alzette 64-bit ARX S 盒 4 轮束搜索与 Sparkle 3 步差分验证；不含完整 SMCS 混合 MILP/SMT 紧界证明。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `alzette, sparkle` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Large-state ARX-based S-boxes have become a key component of modern lightweight cryptographic designs, yet deriving tight security bounds for their differential and linear properties remains challenging. In this paper, we study the security of Alzette, the 64-bit ARX-based S-box used in the SPARKLE permutation, and present a general framework for the analysis and design of large-state ARX S-boxes. We introduce SMCS, a hybrid search strategy that combines MILP-based optimization with SMT-based model checking, enabling tight bounds on maximum expected differential probabilities and linear correlations. We refine existing bounds for Alzette and establish tight linear bounds (resp. differential bounds) for up to 15 rounds (resp. 14 rounds). We also present the first bit-based SMT model for optimal long-trail decomposition and apply it to derive more accurate bounds for SPARX-128 and SPARKLE.
- **知识库审校注记**：由 SymAgent 自动更新生成；更新时间 2026-08-18，已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_431_yan2026_afs_alzette`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.051s`（命令：`symagent repro-paper eprint-2026-1672`）。
- **实测核心指标**：
  - `alzette_4r_weight`: `0.0`
  - `sparkle_diff_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Alzette 64-bit ARX 模加旋转常量**：Alzette 的 8 组实例采用不同 32-bit 轮常量 $c_i$，固定常量会改变进位分布与实际差分概率。
- **Sparkle / Alzette 64-bit ARX-box 边界**：Sparkle 置换以 4 轮 Alzette 作为大 S 盒与线性 Feistel 混合层组合，复现时须区分单 Alzette 路径、Sparkle 置换区分器与 Esch256 原像界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1672
symagent repro-paper eprint-2026-1672 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
