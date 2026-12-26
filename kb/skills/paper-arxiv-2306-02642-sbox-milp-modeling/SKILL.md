---
name: paper-arxiv-2306-02642-sbox-milp-modeling
description: "Paper reproduction playbook for Efficient Algorithms for Modeling SBoxes Using MILP (2023, arxiv-2306-02642): verified executable cryptanalysis workflow and strict scope boundaries."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, MILP, CNF, S-box, DDT, LAT, BCT, SboxAnalyzer, modeling, arxiv-2306-02642]
---

# 论文复现指南：4-bit S 盒 MILP 线性不等式高效自动建模（DDT/LAT/BCT 12 表全验证）（2023）

## 1. 论文信息与边界声明
- **论文**：Debranjan Pal, Vishal Pankaj Chandratreya, Dipanwita Roy Chowdhury, *"Efficient Algorithms for Modeling SBoxes Using MILP"*（arXiv, 2023；分类 `4-tooling`；库内 slug `arxiv-2306-02642`）。
- **原始链接**：http://arxiv.org/abs/2306.02642v1
- **严格边界**：对 PRESENT/MIDORI/PRINCE/CRAFT 四个 4-bit S 盒的 DDT、LAT、BCT 共 12 张表执行精确 Quine–McCluskey + 贪心集合覆盖 MILP/CNF 最小化并逐点 256 点全验证；不含 8-bit S 盒 MILP 启发式。

## 2. 核心方法与建模要点
- **自动化不等式最小化**：S 盒的 DDT、LAT、BCT 支撑集建模是 MILP/SAT 对称密码自动搜索的性能瓶颈。将所有禁戒转换点视为布尔函数真值表，通过 Quine–McCluskey 素蕴涵项归约 + 贪心集合覆盖，可把上百条原始禁戒点压缩为 37–57 条紧凑线性不等式，并可直接写入 Gurobi/OR-Tools。
- **12 表全量验证**：对 PRESENT、MIDORI、PRINCE、CRAFT 四个代表性 4-bit S 盒的 **DDT、LAT、BCT 共 12 张表**全部执行 `sbox_analyzer.export_table_constraints`，逐点在全部 256 个布尔点上验证 100% 等价（0 漏删、0 误删）。

## 3. 平台实测复现数据（已独立复核 `verified=True`）
- **实测耗时**：`0.136s`（固定确定性种子，可一键复现）
- **复现命令**：`symagent repro-paper arxiv-2306-02642`
- **sbox_milp_counts**：`present={'ddt_ineq': 42, 'lat_ineq': 37, 'bct_ineq': 39, 'all_exact': True}`, `midori={'ddt_ineq': 48, 'lat_ineq': 38, 'bct_ineq': 42, 'all_exact': True}`, `prince={'ddt_ineq': 57, 'lat_ineq': 40, 'bct_ineq': 52, 'all_exact': True}`, `craft={'ddt_ineq': 48, 'lat_ineq': 38, 'bct_ineq': 42, 'all_exact': True}`

## 4. 易错陷阱与方法边界
- 启发式集合覆盖生成的线性不等式必须做全真值表验证，否则即便漏掉 1 个禁戒点也会导致求解器产出非法差分/线性轨迹。
- 不等式条数越少不一定求解越快，不等式紧致度（facet-defining 程度）同样影响 MILP 松弛间隙。

## 5. 复现入口与关联文件
- Agent 工具：`analyze_sbox`、`reproduce_paper`
- 命令行：`symagent repro-paper arxiv-2306-02642 --json`
- [sbox_analyzer.py](file:///d:/毕设相关/symagent/src/symagent/analysis/sbox_analyzer.py)
