---
name: paper-gauravaram2011-groestl-design
description: "Paper reproduction playbook for Praveen Gauravaram, Lars R. Knudsen, Krystian Matusiewicz, Florian Mendel, Christian Rechberger, Martin Schläffer, Søren S. Thomsen (2011, m47-gauravaram2011-groestl) - Grøstl - a SHA-3..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, GROESTL, 1.3-design-hash, m47-gauravaram2011-groestl]
---

# 论文复现指南：Grøstl - a SHA-3 Candidate (Version 2.0.1)（2011）

## 1. 论文信息与边界声明
- **论文**：Praveen Gauravaram, Lars R. Knudsen, Krystian Matusiewicz, Florian Mendel, Christian Rechberger, Martin Schläffer, Søren S. Thomsen, *"Grøstl - a SHA-3 Candidate (Version 2.0.1)"*（NIST SHA-3 Finalist Specification，2011；分类 `1.3-design-hash`；库内 slug `m47-gauravaram2011-groestl`）。
- **原始链接**：https://www.groestl.info/Groestl.pdf
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`groestl`。
- **严格边界**：精确核验 NIST SHA-3 决赛算法 Grøstl-256 与 Grøstl-512 官方标准测试向量。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `groestl` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：SHA-3 Round 3 specification of Grøstl-256/512 using two large AES-like permutations P and Q.

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_440_m47_groestl`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.077s`（命令：`symagent repro-paper m47-gauravaram2011-groestl`）。
- **实测核心指标**：
  - `groestl256_kat_ok`: `True`
  - `groestl512_kat_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Grøstl 双置换 $P/Q$ 独立差分路径**：Grøstl 压缩函数为 $P(h\oplus m)\oplus Q(m)\oplus h$，Rebound 攻击需同步协调 $P$ 与 $Q$ 或固定一侧以控制自由度。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper m47-gauravaram2011-groestl
symagent repro-paper m47-gauravaram2011-groestl --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
