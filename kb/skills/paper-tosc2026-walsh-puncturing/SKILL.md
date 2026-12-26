---
name: paper-tosc2026-walsh-puncturing
description: "Paper reproduction playbook for Walsh Spectrum Puncturing Revisited: Toward Automated Linear Key Recovery Attacks (2026, doi-10-46586-tosc-v2026-i1-318-344): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, Walsh, linear, puncturing, GIFT, PRESENT, LAT, doi-10-46586-tosc-v2026-i1-318-344]
---

# 论文复现指南：Walsh 谱穿孔（Walsh Spectrum Puncturing）与自动化线性分析（2026）

## 1. 论文信息与边界声明
- **论文**：Chengan Hou, Shuyi Wang, Meicheng Liu, *"Walsh Spectrum Puncturing Revisited: Toward Automated Linear Key Recovery Attacks"*（DOI 10.46586/tosc.v2026.i1.318-344, 2026；分类 `1.1-B`；库内 slug `doi-10-46586-tosc-v2026-i1-318-344`）。
- **原始链接**：https://doi.org/10.46586/tosc.v2026.i1.318-344
- **严格边界**：精确统计 GIFT/PRESENT 4-bit S 盒 Walsh 谱零项（puncturing 候选）并验证 4 轮线性特征；不含自动子密钥剪枝密钥恢复全流程。

## 2. 核心方法与建模要点
- **核心洞见**：S 盒的线性逼近表（LAT）中存在大量严格为零的 Walsh 系数 $\text{LAT}[\alpha][\beta] = 0$。Walsh 谱穿孔利用这些结构化零点，在密钥恢复阶段剪除对相关度零贡献的子密钥比特或输入状态子空间。
- **复现内容**：精确构建 GIFT 与 PRESENT 4-bit S 盒全 LAT，统计所有 225 个非零掩码对中的精确零项个数（两者均为 93 个），并结合 `gift_linear.search` 与 `present_linear.search` 验证 4 轮最优线性特征。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`7.519s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-46586-tosc-v2026-i1-318-344`
- **gift_lat_zero_entries**：`93`
- **gift_nl**：`4.0`
- **present_lat_zero_entries**：`93`
- **present_nl**：`4.0`
- **gift_4r_linear_corr_log2**：`-5.0`
- **present_4r_linear_corr_log2**：`-6.0`

## 4. 易错陷阱与方法边界
- 忽略输入/输出掩码的位序约定（MSB vs LSB）会导致穿孔索引错位。
- 零 Walsh 项只在特定掩码条件下成立，多轮组合需验证不破坏下游掩码可达性。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-46586-tosc-v2026-i1-318-344 --json`
- [gift_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/gift_linear.py)
- [present_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/present_linear.py)
