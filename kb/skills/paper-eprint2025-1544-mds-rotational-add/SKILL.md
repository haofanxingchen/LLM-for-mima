---
name: paper-eprint2025-1544-mds-rotational-add
description: "Paper reproduction playbook for see ePrint (2025, curated-2025-mds-rotational-add) - MDS Diffusion Layers for Arithmetization-Oriented Symmetric Ciphers: The Rotational-Add Construction"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, POSEIDON2, 1.3-K, curated-2025-mds-rotational-add]
---

# 论文复现指南：MDS Diffusion Layers for Arithmetization-Oriented Symmetric Ciphers: The Rotational-Add Construction（2025）

## 1. 论文信息与边界声明
- **论文**：see ePrint, *"MDS Diffusion Layers for Arithmetization-Oriented Symmetric Ciphers: The Rotational-Add Construction"*（ePrint 2025/1544，2025；分类 `1.3-K`；库内 slug `curated-2025-mds-rotational-add`）。
- **原始链接**：https://eprint.iacr.org/2025/1544
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`poseidon2`。
- **严格边界**：在 F_17 上穷举验证 3×3 循环旋转-加法矩阵全部 1×1/2×2/3×3 子式非零，证明严格 MDS（BN=4）。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `poseidon2` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：面向 arithmetization-oriented 密码的旋转-加法 MDS 扩散层构造； 可作为线性层/S 盒设计空间的近期方法。
- **知识库审校注记**：2025；设计方案，不是攻击结果。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_430_mds2025_rotational_add`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper curated-2025-mds-rotational-add`）。
- **实测核心指标**：
  - `field_p`: `17`
  - `matrix_size`: `3`
  - `det3_mod_p`: `4`
  - `all_minors_nonzero_mds`: `True`
  - `branch_number`: `4`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Poseidon2 / AO 素域算术与 CICO 边界**：算术化友好密码基于大素域 $\mathbb{F}_p$ 幂映射 $x^\alpha$，缩减轮小素域（如 $p=257$）的插值/Graeffe/Gröbner 验证用于检验代数增长规律，外推至 64–256 位素域时必须计入 NTT 访存与 Macaulay 矩阵内存下界。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2025-mds-rotational-add
symagent repro-paper curated-2025-mds-rotational-add --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
