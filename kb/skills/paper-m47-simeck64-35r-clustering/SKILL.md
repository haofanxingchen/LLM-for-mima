---
name: paper-m47-simeck64-35r-clustering
description: "Paper reproduction playbook for Kai Zhang, Jie Guan, Bin Hu, et al. (2021, m47-simeck64-35r-clustering) - Differential Clustering and Dynamic Key-Guessing Cryptanalysis of 35-Round Simeck64/128"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SIMECK, 2.1-differential-clustering, m47-simeck64-35r-clustering]
---

# 论文复现指南：Differential Clustering and Dynamic Key-Guessing Cryptanalysis of 35-Round Simeck64/128（2021）

## 1. 论文信息与边界声明
- **论文**：Kai Zhang, Jie Guan, Bin Hu, et al., *"Differential Clustering and Dynamic Key-Guessing Cryptanalysis of 35-Round Simeck64/128"*（IACR ToSC / Designs, Codes and Cryptography，2021；分类 `2.1-differential-clustering`；库内 slug `m47-simeck64-35r-clustering`）。
- **原始链接**：https://eprint.iacr.org/2020/1112
- **研究领域与目标原语**：现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）｜关联算法：`simeck`。
- **知识库关联攻击基准**：Simeck64/128 differential-clustering (35/44r)。
- **严格边界**：核验 Simeck64/128 官方向量（45ce69025f7ab7ed）与 4 轮差分分析；不含 35 轮完整聚类密钥恢复。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `现代主流对称与哈希算法 SOTA 攻击基准（Modern-47 SOTA Cryptanalysis）`，针对 `simeck` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Leverages strong differential hull clustering in Simeck64/128 to achieve 35/44-round single-key differential key recovery.
- **关键攻击指标（Simeck64/128）**：类型 `differential-clustering`，攻击/区分轮数 `35/44`，时间 $2^{118.0}$，数据 $2^{63.0}$，内存 $2^{64.0}$。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch12.py::_repro_450_m47_simeck64_clustering`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper m47-simeck64-35r-clustering`）。
- **实测核心指标**：
  - `simeck64_128_kat_ok`: `True`
  - `simeck_diff_verified`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **SOTA 轮数与攻击口径严格对齐**：区分区分器轮数（distinguisher rounds）与密钥恢复轮数（key-recovery rounds），以及单密钥（SK）、相关密钥（RK/RTK）、半自由起始（SFS）与完整哈希碰撞的不同前提。
- **Simeck 移位参数与聚类效应**：Simeck 采用 `(0, 5, 1)` 循环移位而非 SIMON 的 `(1, 8, 2)`，且轮密钥复用轮函数本身，动态密钥猜测与路径聚类须按正确参数建模。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-simeck64-35r-clustering
symagent repro-paper m47-simeck64-35r-clustering --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch12.py`、`src/symagent/analysis/paper_repro_suite.py`
