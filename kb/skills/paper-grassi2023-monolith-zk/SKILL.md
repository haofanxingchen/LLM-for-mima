---
name: paper-grassi2023-monolith-zk
description: "Paper reproduction playbook for Lorenzo Grassi, Dmitry Khovratovich, Reinhard Lüftenegger, Christian Rechberger, Markus Schofnegger, Roman Walch (2023, eprint-2023-1025-monolith) - Hash Functions Monolith for ZK Appli..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, 1.3-K, eprint-2023-1025-monolith]
---

# 论文复现指南：Hash Functions Monolith for ZK Applications: May the Speed of SHA-3 be With You（2023）

## 1. 论文信息与边界声明
- **论文**：Lorenzo Grassi, Dmitry Khovratovich, Reinhard Lüftenegger, Christian Rechberger, Markus Schofnegger, Roman Walch, *"Hash Functions Monolith for ZK Applications: May the Speed of SHA-3 be With You"*（ePrint 2023/1025，2023；分类 `1.3-K`；库内 slug `eprint-2023-1025-monolith`）。
- **原始链接**：https://eprint.iacr.org/2023/1025
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`poseidon2`。
- **严格边界**：穷举验证 Monolith Bars 查表层奇维度 χ_7 双射性与偶维度 χ_8 非双射性（Daemen 定理）；非完整 Goldilocks 哈希实现。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `poseidon2` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：提出面向零知识证明查找表（lookup）算术化的高速哈希族 Monolith，在 Goldilocks/Mersenne-31 素域上结合查表 S 盒（Bars）与低次代数层，实现接近 SHA-3 的原生 CPU 吞吐量。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_421_grassi2023_monolith`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2023-1025-monolith`）。
- **实测核心指标**：
  - `chi7_bijective`: `True`
  - `chi8_non_bijective_even_n`: `True`
  - `chi7_domain`: `128`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Poseidon2 / AO 素域算术与 CICO 边界**：算术化友好密码基于大素域 $\mathbb{F}_p$ 幂映射 $x^\alpha$，缩减轮小素域（如 $p=257$）的插值/Graeffe/Gröbner 验证用于检验代数增长规律，外推至 64–256 位素域时必须计入 NTT 访存与 Macaulay 矩阵内存下界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2023-1025-monolith
symagent repro-paper eprint-2023-1025-monolith --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
