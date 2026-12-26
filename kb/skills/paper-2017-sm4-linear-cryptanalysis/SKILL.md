---
name: paper-2017-sm4-linear-cryptanalysis
description: "Paper reproduction playbook for New Linear Cryptanalysis of Chinese Commercial Block Cipher Standard SM4 (2017, doi-10-1155-2017-1461520): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SM4, linear, S-box, FWHT, hull, CP-SAT, doi-10-1155-2017-1461520]
---

# 论文复现指南：SM4 国密分组密码线性分析：S 盒 FWHT 指标、线性特征与差分壳（2017）

## 1. 论文信息与边界声明
- **论文**：Yu Liu, Huicong Liang, Wei Wang, Meiqin Wang, *"New Linear Cryptanalysis of Chinese Commercial Block Cipher Standard SM4"*（DOI 10.1155/2017/1461520, 2017；分类 `1.1-B`；库内 slug `doi-10-1155-2017-1461520`）。
- **原始链接**：https://doi.org/10.1155/2017/1461520
- **严格边界**：精确计算 SM4 8-bit S 盒 FWHT 非线性度（112）与 DU（4），并验证 4 轮 CP-SAT 线性特征与 6 轮差分壳；不含 22+ 轮多维线性密钥恢复。

## 2. 核心方法与建模要点
- **SM4 结构**：国密标准 SM4 采用 4 分支广义 Feistel 结构、仿射等价于 AES 的 8-bit S 盒及 32-bit 线性变换 $L(B) = B \oplus (B\lll 2) \oplus (B\lll 10) \oplus (B\lll 18) \oplus (B\lll 24)$（分支数 5）。
- **复现步骤**：通过 FWHT 精确测出 SM4 S 盒 `NL=112, max|LAT|=16, DU=4, deg=7`；调用 `sm4_linear.sm4_search(rounds=4)` 求解并独立验证 SM4 4 轮 CP-SAT 最优线性特征（`-3.0`）；并调用 `sm4_hull.estimate(rounds=6)` 核验 6 轮差分壳下界（`-12.0`）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`33.529s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper doi-10-1155-2017-1461520`
- **sm4_sbox_du**：`4`
- **sm4_sbox_nl**：`112`
- **sm4_sbox_lat_max**：`16`
- **sm4_sbox_degree**：`7`
- **sm4_4r_linear_corr_log2**：`-3.0`
- **sm4_4r_linear_verified**：`True`
- **sm4_6r_diff_hull_log2**：`-12.0`

## 4. 易错陷阱与方法边界
- SM4 单轮仅更新 1/4 状态（1 个 32-bit 字），4 轮才完成全部 4 字更新，因此 4 轮线性特征仅激活极少 S 盒。
- 线性分析中对 $L$ 须使用线性转置 $L^T$（由于循环移位对称性可精确求逆移位）。

## 5. 复现入口与关联文件
- Agent 工具：`run_hull`、`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper doi-10-1155-2017-1461520 --json`
- [sm4_linear.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sm4_linear.py)
- [sm4_hull.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sm4_hull.py)
