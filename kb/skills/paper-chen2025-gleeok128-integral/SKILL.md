---
name: paper-chen2025-gleeok128-integral
description: "Paper reproduction playbook for Siwei Chen, Peipei Xie, Shengyuan Xu, Xiutao Feng, Zejun Xiang, Xiangyong Zeng (2025, arxiv-2512-04675) - Cryptanalysis of Gleeok-128"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 1.1-E, arxiv-2512-04675]
---

# 论文复现指南：Cryptanalysis of Gleeok-128（2025）

## 1. 论文信息与边界声明
- **论文**：Siwei Chen, Peipei Xie, Shengyuan Xu, Xiutao Feng, Zejun Xiang, Xiangyong Zeng, *"Cryptanalysis of Gleeok-128"*（arXiv 2512.04675，2025；分类 `1.1-E`；库内 slug `arxiv-2512-04675`）。
- **原始链接**：https://arxiv.org/abs/2512.04675
- **研究领域与目标原语**：积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）｜关联算法：`present`。
- **严格边界**：构建 Gleeok 类三分支并行 SPN 异或 PRF 原型（3 轮 PRESENT 分支），实测验证 16 明文积分平衡性经多分支异或完全保持；非完整 Gleeok-128 密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `积分、可分性与单项式预测分析（Integral / Division Property / Zero-Sum）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Gleeok is a family of low latency keyed pseudorandom functions (PRFs) consisting of three parallel SPN based permutations whose outputs are XORed to form the final value. Both Gleeok-128 and Gleeok-256 use a 256 bit key, with block sizes of 128 and 256 bits, respectively. Owing to its multi branch structure, evaluating security margins and mounting effective key recovery attacks present nontrivial challenges. This paper provides the first comprehensive third party cryptanalysis of Gleeok-128. We introduce a two stage MILP based framework for constructing branch wise and full cipher differential linear (DL) distinguishers, together with an integral based key recovery framework tailored to multi branch designs. Our DL analysis yields 7, 7, 8, and 4 round distinguishers for Branch 1, Branch 2, Branch 3, and Gleeok-128, respectively, with squared correlations approximately 2 to the power minus 88.12, 2 to the power minus 88.12, 2 to the power minus 38.73, and 2 to the power minus 49.04, outperforming those in the design document except for the full PRF case. By tightening algebraic degree bounds, we further derive 9, 9, and 7 round integral distinguishers for the three branches and a 7 round distinguisher for the full PRF, extending the designers results by 3, 3, and 2 rounds and by 2 rounds, respectively. These integral properties enable 7 round and 8 round key recovery attacks in the non full codebook and full codebook settings. In addition, we identify a flaw in the original linear security evaluation of Branch 3, showing that it can be distinguished over all 12 rounds with data complexity about 2 to the power 48. We also propose optimized linear layer parameters that significantly improve linear resistance without sacrificing diffusion. Our results advance the understanding of Gleeok-128 and provide general methods for analyzing multi branch symmetric designs.
- **知识库审校注记**：arXiv 自动采集（published 2025-12-04，keyword=integral/medium）；数值/分类待人工复核。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch9.py::_repro_320_chen2025_gleeok128`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper arxiv-2512-04675`）。
- **实测核心指标**：
  - `three_branch_3r_xor_integral_sum`: `0x0`
  - `multibranch_integral_preserved`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **充分条件边界与高阶可整除性**：传统可分性给出的平衡位是充分而非必要条件（未知不代表不平衡）；扩展至三子集可分性、单项式预测或 Split-and-Cancel 时，务必在多组随机密钥下实测异或和为 0 以排除位序错误。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper arxiv-2512-04675
symagent repro-paper arxiv-2512-04675 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch9.py`、`src/symagent/analysis/paper_repro_suite.py`
