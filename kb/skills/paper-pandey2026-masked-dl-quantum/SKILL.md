---
name: paper-pandey2026-masked-dl-quantum
description: "Paper reproduction playbook for Shobhit Pandey, Sarbani Sen, Debajyoti Bera, Ravi Anand (2026, arxiv-2608-24799) - Masked Differential-linear Distinguishers and Quantum Approaches"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-C, arxiv-2608-24799]
---

# 论文复现指南：Masked Differential-linear Distinguishers and Quantum Approaches（2026）

## 1. 论文信息与边界声明
- **论文**：Shobhit Pandey, Sarbani Sen, Debajyoti Bera, Ravi Anand, *"Masked Differential-linear Distinguishers and Quantum Approaches"*（arXiv 2608.24799，2026；分类 `1.1-C`；库内 slug `arxiv-2608-24799`）。
- **原始链接**：https://arxiv.org/abs/2608.24799
- **研究领域与目标原语**：差分-线性与连通表分析（Differential-Linear / DLCT / MAC / DATF）｜关联算法：`present`。
- **严格边界**：在 PRESENT 4-bit S 盒上精确验证掩码自相关 MAC 在 α=β 时严格退化为 DLCT 且在非对称掩码 α≠β 下存在 ≥0.5 强相关性；非量子电路硬件运行。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分-线性与连通表分析（Differential-Linear / DLCT / MAC / DATF）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We introduce masked auto-correlation, a new primitive for the cryptanalysis of symmetric-key primitives, together with a quantum attack pipeline built on it. For a permutation $f$, output masks $α,β$, and an input difference $w$, masked auto-correlation (MAC) measures the correlation between the masked outputs $α\cdot f(x)$ and $β\cdot f(x\oplus w)$. The associated masked differential-linear (MDL) approximations strictly generalize several classical techniques; ordinary linear cryptanalysis, differential-linear cryptanalysis, and the differential-linear connectivity table all arise as special cases. Our central object of study is the problem of finding mask pairs with large masked cross-correlation -- those that yield powerful distinguishers -- which we call MAC Fishing. We give a constant-query quantum algorithm that samples such pairs according to their squared correlation, and we prove an exponential classical lower bound of $Ω(N/\log N)$ queries, by adapting the hardness of Fourier Fishing. To our knowledge this is the first result pairing a quantum upper bound with a classical lower bound for the core task of identifying high-correlation approximations, making quantum algorithms an absolute necessity. Building on this, we analyse the distribution of masked auto-correlation for random permutations, and then construct capacity-based distinguishers and key-recovery attacks, both classically and with a quadratic quantum speed-up using amplitude estimation. We validate our claims with experiments on reduced-round mini-AES.
- **知识库审校注记**：arXiv 自动采集（published 2026-08-25，keyword=differential-linear/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch8.py::_repro_302_pandey2026_masked_dl`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.023s`（命令：`symagent repro-paper arxiv-2608-24799`）。
- **实测核心指标**：
  - `mac_reduces_to_dlct_exact`: `True`
  - `max_asymmetric_mac_present`: `1.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **中间连接层与 fresh-key 实证**：经典独立假设 $c_{\text{DL}}=p\cdot q^2$ 在中间轮常出现显著偏差甚至符号抵消，必须结合精确 DLCT/MAC 或多组随机新鲜密钥（fresh keys）直接实证相关性与 z-score。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2608-24799
symagent repro-paper arxiv-2608-24799 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch8.py`、`src/symagent/analysis/paper_repro_suite.py`
