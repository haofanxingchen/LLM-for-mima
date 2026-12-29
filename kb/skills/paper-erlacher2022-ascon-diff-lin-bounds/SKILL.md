---
name: paper-erlacher2022-ascon-diff-lin-bounds
description: "Paper reproduction playbook for Johannes Erlacher, Florian Mendel, Maria Eichlseder (2022, openalex-bounds-for-the-security-of-ascon-against-differential-and-linear-cryptanalysis) - Bounds for the Security of Ascon ag..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, 1.1-A, openalex-bounds-for-the-security-of-ascon-against-differential-and-linear-cryptanalysis]
---

# 论文复现指南：Bounds for the Security of Ascon against Differential and Linear Cryptanalysis（2022）

## 1. 论文信息与边界声明
- **论文**：Johannes Erlacher, Florian Mendel, Maria Eichlseder, *"Bounds for the Security of Ascon against Differential and Linear Cryptanalysis"*（IACR Transactions on Symmetric Cryptology，2022；分类 `1.1-A`；库内 slug `openalex-bounds-for-the-security-of-ascon-against-differential-and-linear-cryptanalysis`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2022.i1.64-87
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`ascon`。
- **严格边界**：精确核验 Ascon 5-bit S 盒 DU=8、NL=8 及 2 轮差分特征下界；不含 5–12 轮 MILP 全局下界穷尽证明。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `ascon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：The NIST Lightweight Cryptography project aims to standardize symmetric cryptographic designs, including authenticated encryption and hashing, suitable for constrained devices. One essential criterion for the evaluation of the 10 finalists is the evidence for their security against attacks like linear and differential cryptanalysis. For Ascon, one of the finalists and previous winner of the CAESAR competition in the ‘lightweight’ category, there is a large gap between the proven bounds and the best known characteristics found with heuristic tools: The bounds only cover up to 3 rounds with 15 differentially and 13 linearly active S-boxes, insufficient for proving a level of security for the full constructions. In this paper, we propose a new modeling strategy for SAT solvers and derive strong bounds for the round-reduced Ascon permutation. We prove that 4 rounds already ensure that any single characteristic has a differential probability or squared correlation of at most 2−72, and 6 rounds at most 2−108. This is significantly below the bound that could be exploited within the query limit for keyed Ascon modes. These bounds are probably not tight. To achieve this result, we propose a new search strategy of dividing the search space into a large number of subproblems based on ‘girdle patterns’, and show how to exploit the rotational symmetry of Ascon using necklace theory. Additionally, we evaluate and optimize several aspects of the pure SAT model, including the counter impleme
- **知识库审校注记**：已核验元数据与技术摘要（IACR Transactions on Symmetric Cryptology, 2022），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_255_erlacher2022_ascon_bounds`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.012s`（命令：`symagent repro-paper openalex-bounds-for-the-security-of-ascon-against-differential-and-linear-cryptanalysis`）。
- **实测核心指标**：
  - `ascon_sbox_du`: `8`
  - `ascon_sbox_nl`: `8.0`
  - `ascon_sigma_1bit_weights`: `[3, 3, 3, 3, 3]`
  - `ascon_1r_min_diff_weight`: `2.0`
  - `ascon_2r_active_sbox_lb`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **Ascon 5-bit χ S 盒与海绵率/容量**：Ascon 5-bit S 盒正向代数次数为 2、逆向次数为 3、DU=8、NL=8；分析置换本身（无率/容量约束）与分析完整 Ascon-128/Ascon-Hash（NIST SP 800-232）的安全口径截然不同。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-bounds-for-the-security-of-ascon-against-differential-and-linear-cryptanalysis
symagent repro-paper openalex-bounds-for-the-security-of-ascon-against-differential-and-linear-cryptanalysis --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
