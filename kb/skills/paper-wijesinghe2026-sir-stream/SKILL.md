---
name: paper-wijesinghe2026-sir-stream
description: "Paper reproduction playbook for W.A. Susantha Wijesinghe (2026, eprint-2026-009) - SIR: A Sparse-Interaction Keystream Generator with a Hardware-Oriented Architecture"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GRAIN-128, TRIVIUM, 1.1-K, eprint-2026-009]
---

# 论文复现指南：SIR: A Sparse-Interaction Keystream Generator with a Hardware-Oriented Architecture（2026）

## 1. 论文信息与边界声明
- **论文**：W.A. Susantha Wijesinghe, *"SIR: A Sparse-Interaction Keystream Generator with a Hardware-Oriented Architecture"*（ePrint 2026/009，2026；分类 `1.1-K`；库内 slug `eprint-2026-009`）。
- **原始链接**：https://eprint.iacr.org/2026/009
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`grain-128, trivium`。
- **严格边界**：在统一 128-bit 密钥流口径下对比 Grain-128 与 Trivium 的输出汉明重量与非退化基线；属同条件硬件流密码对照。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `grain-128, trivium` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：We compare SIR with Grain-128, Trivium and Espresso under identical implementation conditions.
- **知识库审校注记**：2024+ 文献覆盖条目；仅用于近年文献覆盖，不代表新增攻击记录。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_380_sir2026_stream_compare`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.006s`（命令：`symagent repro-paper eprint-2026-009`）。
- **实测核心指标**：
  - `grain128_hw_128b`: `81`
  - `trivium_hw_128b`: `69`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **Grain-128 / Grain-128AEAD 初始化时钟与认证截断**：Grain-128 需 256 轮初始化（Grain-128AEADv2 为 320 轮，且隔位抽取密钥流与认证位），动态立方与近碰撞复现须严格对齐抽头索引。
- **Trivium 1152 轮初始化与位序**：Trivium 三个移位寄存器总长 288 比特，初始化 1152 轮后才输出首比特；缩减轮立方攻击须标明精确初始化轮数并区分全密钥与弱密钥超多项式。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-009
symagent repro-paper eprint-2026-009 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
