---
name: paper-crax2024-sat-diff-linear
description: "Paper reproduction playbook for see DOI (2024, curated-2024-crax-sat-differential-linear) - SAT-Based Automatic Searching for Differential and Linear Trails: Applying to CRAX"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, ALZETTE, PRESENT, 1.1-A, curated-2024-crax-sat-differential-linear]
---

# 论文复现指南：SAT-Based Automatic Searching for Differential and Linear Trails: Applying to CRAX（2024）

## 1. 论文信息与边界声明
- **论文**：see DOI, *"SAT-Based Automatic Searching for Differential and Linear Trails: Applying to CRAX"*（Chinese Journal of Electronics，2024；分类 `1.1-A`；库内 slug `curated-2024-crax-sat-differential-linear`）。
- **原始链接**：https://doi.org/10.23919/cje.2022.00.313
- **研究领域与目标原语**：差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）｜关联算法：`alzette, present`。
- **严格边界**：使用 PySAT Glucose3 对 4-bit S 盒精确 DDT 进行 CNF 不可满足编码并区分合法/非法差分转移；不含 CRAX 全轮多步 CNF 穷尽搜索。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `差分密码分析与结构扩展（Differential / Truncated / Impossible / Neural / Fault）`，针对 `alzette, present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：给出 SAT 自动搜索差分/线性 trail 的编码，并应用于 CRAX； 可作为跨算法 SAT 建模与 trail 搜索的参考实现。
- **知识库审校注记**：2024；具体 SAT 变量/约束需读全文。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch7.py::_repro_258_crax2024_sat_trails`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.01s`（命令：`symagent repro-paper curated-2024-crax-sat-differential-linear`）。
- **实测核心指标**：
  - `pysat_ddt_clauses`: `159`
  - `valid_pair_sat`: `True`
  - `impossible_pair_unsat`: `True`
  - `alzette_2r_weight`: `0.0`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **单条特征 vs 差分壳聚类 & 模型隔离**：单条差分特征概率基于独立轮密钥马尔可夫假设，实际多路径汇聚（hull）或密钥相关性会改变真实概率；相关密钥/故障/神经模型结果不可与标准单密钥黑盒区分器直接横向比较。
- **Alzette 64-bit ARX 模加旋转常量**：Alzette 的 8 组实例采用不同 32-bit 轮常量 $c_i$，固定常量会改变进位分布与实际差分概率。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper curated-2024-crax-sat-differential-linear
symagent repro-paper curated-2024-crax-sat-differential-linear --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch7.py`、`src/symagent/analysis/paper_repro_suite.py`
