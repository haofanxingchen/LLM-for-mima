---
name: paper-civek2026-gaston-td-dl
description: "Paper reproduction playbook for Aslı Başak Civek, Cihangir Tezcan (2026, crossref-10-1109-isctrkiye-72907-2026-11779327) - Truncated Differential and Differential-Linear Cryptanalysis of Gaston"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ASCON, 1.1-C, crossref-10-1109-isctrkiye-72907-2026-11779327]
---

# 论文复现指南：Truncated Differential and Differential-Linear Cryptanalysis of Gaston（2026）

## 1. 论文信息与边界声明
- **论文**：Aslı Başak Civek, Cihangir Tezcan, *"Truncated Differential and Differential-Linear Cryptanalysis of Gaston"*（2026 19th International Conference on Information Security and Cryptology (ISCTürkiye)，2026；分类 `1.1-C`；库内 slug `crossref-10-1109-isctrkiye-72907-2026-11779327`）。
- **原始链接**：https://doi.org/10.1109/(isctrkiye)72907.2026.11779327
- **研究领域与目标原语**：差分-线性与连通表分析（Differential-Linear / DLCT / MAC / DATF）｜关联算法：`ascon`。
- **严格边界**：构建 Gaston 类 5-bit 循环列奇偶混合层（TCPM）并验证其双射性、分支数 ≥4 及 5-bit S 盒完整 DLCT 极值；非 3.25 轮完整 Gaston 攻击。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分-线性与连通表分析（Differential-Linear / DLCT / MAC / DATF）`，针对 `ascon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Gaston is a proof-of-concept lightweight cryptographic permutation designed to demonstrate the effectiveness of the circulant twin column parity mixer (TCPM), a novel mixing layer. Its stronger differential properties may make it competitive with Ascon in certain applications. Since it has no fixed mode of operation, the number of rounds is left to cryptanalysts to determine for different constructions. In this study, we investigate Gaston's truncated differential (TD) and differential-linear (DL) distinguishers to provide insight into selecting a suitable number of rounds. We identify the first 2.25- and 3.25-round TD distinguishers with probabilities of 1 and 2−1. 67, respectively, with the latter being higher than the 2−2probability expected for a random permutation. As for DL cryptanalysis, we identify the first 3- and 4-round DL distinguishers with biases of 2−10and 2−25, respectively, with the former detected experimentally and the latter obtained theoretically. Moreover, to enable large-scale verification of existing theoretical results and the search for DL distinguishers, we optimize Gaston for GPUs using CUDA, achieving a processing rate of 234.7812-round permutations per second on an RTX 4090 GPU. This optimization not only helps us experimentally determine suitable distinguishers for Gaston but also allows us to verify some reported differential and linear trails, for which we observe close agreement with their theoretical estimates. Overall, our results indicate
- **知识库审校注记**：Crossref DOI 元数据草稿；已分类，仍需核验原文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_303_civek2026_gaston`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.003s`（命令：`symagent repro-paper crossref-10-1109-isctrkiye-72907-2026-11779327`）。
- **实测核心指标**：
  - `tcpm_5bit_bijective`: `True`
  - `tcpm_5bit_branch_number`: `4`
  - `ascon_sbox_max_dlct`: `16`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **中间连接层与 fresh-key 实证**：经典独立假设 $c_{\text{DL}}=p\cdot q^2$ 在中间轮常出现显著偏差甚至符号抵消，必须结合精确 DLCT/MAC 或多组随机新鲜密钥（fresh keys）直接实证相关性与 z-score。
- **Ascon 5-bit χ S 盒与海绵率/容量**：Ascon 5-bit S 盒正向代数次数为 2、逆向次数为 3、DU=8、NL=8；分析置换本身（无率/容量约束）与分析完整 Ascon-128/Ascon-Hash（NIST SP 800-232）的安全口径截然不同。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper crossref-10-1109-isctrkiye-72907-2026-11779327
symagent repro-paper crossref-10-1109-isctrkiye-72907-2026-11779327 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
