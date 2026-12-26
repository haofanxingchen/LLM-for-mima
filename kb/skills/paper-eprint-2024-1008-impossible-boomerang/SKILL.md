---
name: paper-eprint-2024-1008-impossible-boomerang
description: "Paper reproduction playbook for Multi-round Dependency Identification: Theoretical Construction and Automatic Search of Impossible Boomerang Distinguishers (2024, eprint-2024-1008-impossible-boomerang): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, impossible-boomerang, BCT, PRESENT, SKINNY, CP-SAT, eprint-2024-1008-impossible-boomerang]
---

# 论文复现指南：不可能回旋镖（Impossible Boomerang）的 CP-SAT 自动搜索与证明（2024）

## 1. 论文信息与边界声明
- **论文**：Xichao Hu, Lin Jiao, Dengguo Feng, Yongqiang Li, Yonglin Hao, Xinxin Gong, *"Multi-round Dependency Identification: Theoretical Construction and Automatic Search of Impossible Boomerang Distinguishers"*（ePrint 2024/1008, 2024；分类 `1.1-D`；库内 slug `eprint-2024-1008-impossible-boomerang`）。
- **原始链接**：https://eprint.iacr.org/2024/1008
- **严格边界**：用 CP-SAT 证明 PRESENT 3 轮（1+1 BCT+1）与 SKINNY-64 2 轮（1+1 BCT）不可能回旋镖及可行对照；不含多轮中间依赖 UBCT/LBCT 联合搜索。

## 2. 核心方法与建模要点
- **数学原理**：将密码分为 $E = E_1 \circ E_m \circ E_0$，其中 $E_0, E_1$ 满足 DDT 可达性、中层 $E_m$ 满足回旋镖连接表支撑集 $\text{BCT}[\beta_i][\gamma_i] > 0$。若对固定端点 $(\alpha, \delta)$，该联合 CP-SAT 可行性模型严格 `INFEASIBLE`，则构成机器证明的不可能回旋镖区分器。
- **非空性核查**：为防模型过度约束产生假 `INFEASIBLE`，`advanced_primitives.check_impossible_boomerang` 在同一模型上同时求出一组 `FEASIBLE` 对照端点，证明模型准确无误。实测在 PRESENT 3 轮（1+1 BCT+1）与 SKINNY-64 2 轮（1+1 BCT）上均完成证明。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`1.326s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper eprint-2024-1008-impossible-boomerang`
- **present_3r**：`alpha_hex=0x0000000000000001`, `delta_hex=0x0000000000000001`, `status=infeasible`, `sanity_feasible={'alpha_hex': '0x0000000000000001', 'delta_hex': '0x0000000000000002'}`
- **skinny_2r**：`alpha_hex=0x0000000000000001`, `delta_hex=0x0000002000000000`, `status=infeasible`, `sanity_feasible={'alpha_hex': '0x0000000000000001', 'delta_hex': '0x0000000000000001'}`

## 4. 易错陷阱与方法边界
- 因 $\text{BCT}[a][0]=16>0$ 与 $\text{BCT}[0][b]=16>0$，上下路径若在中间 S 盒不重叠则可无阻切换；因此必须在所有可能中层路径强制相交于 BCT 零项才能得 `INFEASIBLE`。
- 仅检查无解而不做同模型可行对照，容易把编码 Bug 误当成数学证明。

## 5. 复现入口与关联文件
- Agent 工具：`run_advanced_primitive`、`search_boomerang`、`reproduce_paper`
- 命令行：`symagent repro-paper eprint-2024-1008-impossible-boomerang --json`
- [advanced_primitives.py](file:///d:/毕设相关/symagent/src/symagent/analysis/advanced_primitives.py)
- [boomerang.py](file:///d:/毕设相关/symagent/src/symagent/analysis/boomerang.py)
