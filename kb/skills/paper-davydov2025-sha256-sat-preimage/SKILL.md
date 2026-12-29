---
name: paper-davydov2025-sha256-sat-preimage
description: "Paper reproduction playbook for Vadim V. Davydov, M. D. Pikhtovnikov, Anastasia Pavlovna Kiryanova, Олег Сергеевич Заикин (2025, openalex-analysis-of-the-cryptographic-strength-of-the-sha-256-hash-function-using-the-s..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA256, 1.2-H, openalex-analysis-of-the-cryptographic-strength-of-the-sha-256-hash-function-using-the-sa]
---

# 论文复现指南：Analysis of the cryptographic strength of the SHA-256 hash function using the SAT approach（2025）

## 1. 论文信息与边界声明
- **论文**：Vadim V. Davydov, M. D. Pikhtovnikov, Anastasia Pavlovna Kiryanova, Олег Сергеевич Заикин, *"Analysis of the cryptographic strength of the SHA-256 hash function using the SAT approach"*（Scientific and technical journal of information technologies mechanics and optics，2025；分类 `1.2-H`；库内 slug `openalex-analysis-of-the-cryptographic-strength-of-the-sha-256-hash-function-using-the-sa`）。
- **原始链接**：https://doi.org/10.17586/2226-1494-2025-25-3-428-437
- **研究领域与目标原语**：经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）｜关联算法：`sha256`。
- **严格边界**：使用 Z3 对完整 32-bit SHA-256 第 0 步压缩函数建立精确布尔位向量模型并实时反求消息字 W0（独立整数重算完全命中）；非多步完整原像。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `经典与前沿哈希碰撞分析（MD5 / SHA-1 / SHA-2 / SAT / Feed-Forward Sponge）`，针对 `sha256` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Cryptographic hash functions play a significant role in modern information security systems by ensuring data integrity and enabling efficient data compression. One of the most important and widely used cryptographic hash functions is SHA-256 that belongs to the SHA-2 family. In this regard, the study of SHA-256 cryptographic resistance using modern cryptanalysis approaches to preimage and collision attacks with an emphasis on the practical feasibility of such attacks is an urgent scientific task. To search for preimages of round-reduced versions of the SHA-256 compression function, the logical cryptanalysis was applied, i.e., cryptanalysis problems were reduced to the Boolean satisfiability problem (SAT). For collision attacks, a combination of logical and differential cryptanalysis was utilized. The work presents a comparison between various methods for reducing the SHA-256 compression function to SAT and evaluates their efficiency. As a result of the work, preimages for 17- and 18-round SHA-256 compression functions were found for the first time as well as preimages for a weakened 19-round compression function. Basic differential paths were constructed, which facilitated faster finding of collisions for the 18-round compression function. Known differential paths were reduced in SAT leading to finding collisions for the 19-round compression function. The work demonstrates the possibility of combining two cryptanalysis methods to enhance the efficiency of analyzing cryptograp
- **知识库审校注记**：已核验元数据与技术摘要（Scientific and technical journal of information technologies mechanics and optics, 2025），并在平台完成可运行复现。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_390_davydov2025_sha256_sat`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.002s`（命令：`symagent repro-paper openalex-analysis-of-the-cryptographic-strength-of-the-sha-256-hash-function-using-the-sa`）。
- **实测核心指标**：
  - `z3_sha256_1step_sat`: `True`
  - `recovered_w0`: `0xe2a536a2`
  - `independent_recheck_exact`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **局部碰撞充分条件与标准填充**：验证单步消息修改、线性消息扩展或截断选择前缀碰撞时，须清晰标注与完整 64/80 步多块碰撞在搜索空间与进位控制上的差距。
- **SHA-256 压缩函数与全哈希边界**：单步/缩减步消息修改或半自由起始（SFS）碰撞/原像仅针对压缩函数内部条件，不等价于带标准 IV 与 Merkle–Damgård 长度填充的完整 SHA-256 碰撞。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper openalex-analysis-of-the-cryptographic-strength-of-the-sha-256-hash-function-using-the-sa
symagent repro-paper openalex-analysis-of-the-cryptographic-strength-of-the-sha-256-hash-function-using-the-sa --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
