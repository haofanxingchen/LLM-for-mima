---
name: paper-zibakhsh2026-bkz-pruning
description: "Paper reproduction playbook for Soheil Zibakhsh, Pedram Aghazadeh, Gabrielle De Micheli, Farinaz Koushanfar (2026, arxiv-2612-20304) - A Learning-Based Perspective on the Computational Cost of Post-Quantum Cryptanalysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, AES, 1.1-K, arxiv-2612-20304]
---

# 论文复现指南：A Learning-Based Perspective on the Computational Cost of Post-Quantum Cryptanalysis（2026）

## 1. 论文信息与边界声明
- **论文**：Soheil Zibakhsh, Pedram Aghazadeh, Gabrielle De Micheli, Farinaz Koushanfar, *"A Learning-Based Perspective on the Computational Cost of Post-Quantum Cryptanalysis"*（arXiv 2612.20304，2026；分类 `1.1-K`；库内 slug `arxiv-2612-20304`）。
- **原始链接**：https://arxiv.org/abs/2612.20304
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`aes`。
- **严格边界**：在 3 维格枚举原型上定量验证部分范数剪枝策略在保持最短向量命中前提下严格缩减搜索节点数；属缩减维度格枚举原型。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `aes` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：As the transition to post-quantum cryptography accelerates, recent advances in AI-assisted cryptanalysis have highlighted the importance of continually assessing its underlying mathematical assumptions and computational security. While recent efforts have investigated new theoretical attacks, we explore a complementary direction: using machine learning to improve established classical lattice-reduction algorithms. We study BKZ, a central lattice-reduction algorithm, whose enumeration-based implementation relies on pruning schedules traditionally optimized using analytical models of individual enumeration calls. Using policy-gradient optimization, we learn pruning schedules directly from measured BKZ runtime. On unseen Short Integer Solution (SIS) instances of dimensions 80, 100, and 120, the learned schedules achieve average speedups of 1.28, 1.14, and 1.06, respectively, over the best fplll configurations selected across pruning strategies and block sizes. Learned pruning also complements a recent BKZ variant, yielding a 2.98-fold speedup over its originally published unpruned configuration on the smallest instance family. Our runtime analysis shows that, in the experimental regime considered, basis maintenance can dominate enumeration costs, illustrating the limitations of optimizing enumeration in isolation. Although our experiments do not directly impact the security estimates of standardized cryptosystems, they demonstrate the potential of machine learning to uncover computational structure overlooked by analytical models and refine our understanding of the cost of classical cryptanalytic algorithms.
- **知识库审校注记**：arXiv 自动采集（published 2026-12-12，keyword=quantum implementation/resource evaluation/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_379_zibakhsh2026_bkz_pruning`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper arxiv-2612-20304`）。
- **实测核心指标**：
  - `full_enum_nodes`: `343`
  - `pruned_enum_nodes`: `77`
  - `pruning_speedup_factor`: `4.45`
  - `svp_vector_found`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **AES 有限域与宽轨迹边界**：SubBytes 基于 $\mathrm{GF}(2^8)/(x^8+x^4+x^3+x+1)$（`0x11B`）求逆加仿射变换，4 轮宽轨迹最小活跃 S 盒为 25；任何降轮或组件级结论不得外推为全 10/12/14 轮单密钥破译。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2612-20304
symagent repro-paper arxiv-2612-20304 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
