---
name: paper-yoon2025-quantum-sha1
description: "Paper reproduction playbook for Seyoung Yoon, Gyeongju Song, Kyungbae Jang, Sangmin Cha, Hwajeong Seo (2025, eprint-2025-1415) - Quantum Implementation of SHA-1"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, SHA1, 1.1-K, eprint-2025-1415]
---

# 论文复现指南：Quantum Implementation of SHA-1（2025）

## 1. 论文信息与边界声明
- **论文**：Seyoung Yoon, Gyeongju Song, Kyungbae Jang, Sangmin Cha, Hwajeong Seo, *"Quantum Implementation of SHA-1"*（ePrint 2025/1415，2025；分类 `1.1-K`；库内 slug `eprint-2025-1415`）。
- **原始链接**：https://eprint.iacr.org/2025/1415
- **研究领域与目标原语**：量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）｜关联算法：`sha1`。
- **严格边界**：核验 FIPS 180-4 SHA-1 官方向量与 Grover 160-bit 预言机查询界（2^80）及论文 985 逻辑量子比特指标；非物理量子电路运行。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `量子密码分析、量子电路资源评估与后量子稳健性（Quantum / Grover / Simon / Circuit）`，针对 `sha1` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：As quantum computing technology rapidly advances, threats to existing symmetric-key and public-key cryptosystems are becoming increasingly real. In this study, we implement a SHA-1 quantum circuit that operates efficiently in a quantum computing environment. We optimize the quantum circuit, focusing on minimizing total circuit depth, a key performance indicator of quantum algorithms. The SHA-1 quantum circuit implementation used 985 qubits, resulting in a measured circuit depth of 9,026. Furthermore, by integrating this optimized circuit with the Grover algorithm, we establish the foundation for an efficient quantum attack on the SHA-1 algorithm. This research is significant not only because it presents a resource-efficient SHA-1 quantum implementation but also because it enables accelerated attacks in a quantum computing environment.
- **知识库审校注记**：2024+ 文献覆盖条目；仅用于近年文献覆盖，不代表新增攻击记录。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch10.py::_repro_375_yoon2025_quantum_sha1`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2025-1415`）。
- **实测核心指标**：
  - `sha1_fips180_kat_ok`: `True`
  - `sha1_grover_preimage_queries_log2`: `79.651`
  - `paper_reported_qubits`: `985`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **经典模拟与物理容错开销鸿沟**：Simon 周期测量分布模拟与 Grover 查询界（$O(2^{k/2})$）仅评估逻辑预言机复杂度，实际容错量子计算还需计入逆计算（uncomputation）、T-depth 与数百万物理量子比特的纠错开销。
- **SHA-1 消息扩展线性性与进位条件**：SHA-1 的 80 步消息扩展在 $\mathrm{GF}(2)$ 上严格线性，但压缩步中的模加与 `Ch/Maj` 布尔函数引入严格比特条件，构造局部碰撞必须同时满足充分条件集合。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2025-1415
symagent repro-paper eprint-2025-1415 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch10.py`、`src/symagent/analysis/paper_repro_suite.py`
