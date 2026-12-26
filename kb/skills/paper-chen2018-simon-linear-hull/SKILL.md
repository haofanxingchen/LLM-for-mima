---
name: paper-chen2018-simon-linear-hull
description: "Paper reproduction playbook for Improved Linear Hull Attack on Round-Reduced SIMON with Dynamic Key-guessing Techniques (2018, chen2018linearhull): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SIMON, linear, linear-hull, ARX, CP-SAT, chen2018linearhull]
---

# 论文复现指南：SIMON 缩减轮线性壳与活跃 AND 线性特征建模（2018）

## 1. 论文信息与边界声明
- **论文**：Huaifeng Chen, Xiaoyun Wang, *"Improved Linear Hull Attack on Round-Reduced SIMON with Dynamic Key-guessing Techniques"*（ePrint 2015/666 / FSE 2016, 2018；分类 `1.1-B`；库内 slug `chen2018linearhull`）。
- **原始链接**：https://eprint.iacr.org/2015/666
- **严格边界**：复现 SIMON32/64 6 轮与 8 轮 CP-SAT 活跃 AND 线性特征及独立核验；不含 21 轮动态密钥猜测壳求和。

## 2. 核心方法与建模要点
- **非线性部件建模**：SIMON 轮函数中的非线性项为按位与 $(x \lll 1) \& (x \lll 8)$。对输出掩码 $\Gamma$，输入线性掩码 $(u, v)$ 合法当且仅当 $\text{supp}(u) \cup \text{supp}(v) \subseteq \text{supp}(\Gamma)$，每活跃 1 比特贡献相关度权值 $-1$（即 $|c| = 2^{-\text{wt}(\Gamma)}$）。
- **复现验证**：调用 `simon_linear.simon_search` 在 CP-SAT 中精确搜索 SIMON32/64 6 轮与 8 轮最优线性特征，并独立逐轮验证每比特掩码传播与相关性指数。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.579s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper chen2018linearhull`
- **simon32_6r_corr_log2**：`-6.0`
- **simon32_6r_verified**：`True`
- **simon32_8r_corr_log2**：`-9.0`
- **simon32_8r_verified**：`True`

## 4. 易错陷阱与方法边界
- SIMON 的 $(1, 8)$ 左循环移位存在同位依赖（当移位重叠形成链时），单轮近似需核查依赖修正。
- 区分单条线性特征相关度与多特征线性壳均方相关度（$\sum c_i^2$）。

## 5. 复现入口与关联文件
- Agent 工具：`search_differential`、`reproduce_paper`
- 命令行：`symagent repro-paper chen2018linearhull --json`
- [simon_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/simon_linear.py)
- [paper_repro_suite.py](file:///d:/毕设相关/symagent/src/symagent/analysis/paper_repro_suite.py)
