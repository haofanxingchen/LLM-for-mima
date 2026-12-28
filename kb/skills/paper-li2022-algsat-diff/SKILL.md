---
name: paper-li2022-algsat-diff
description: "Paper reproduction playbook for Huina Li, Haochen Zhang, Guozhen Liu, Kai Hu, Jian Guo, Weidong Qiu (2022, eprint-2022-1641) - AlgSAT - a SAT Method for Search and Verification of Differential Characteristics from Alg..."
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, XOODOO, ASCON, 1.3-K, eprint-2022-1641]
---

# 论文复现指南：AlgSAT - a SAT Method for Search and Verification of Differential Characteristics from Algebraic Perspective（2022）

## 1. 论文信息与边界声明
- **论文**：Huina Li, Haochen Zhang, Guozhen Liu, Kai Hu, Jian Guo, Weidong Qiu, *"AlgSAT - a SAT Method for Search and Verification of Differential Characteristics from Algebraic Perspective"*（ePrint 2022/1641，2022；分类 `1.3-K`；库内 slug `eprint-2022-1641`）。
- **原始链接**：https://eprint.iacr.org/2022/1641
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`xoodoo, ascon`。
- **严格边界**：使用 PySAT Glucose3 对 Xoodoo 3-bit χ 层建立精确布尔差分 CNF 约束，区分合法与非法差分转移；非完整 4 轮 XoodooSat 求解。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `xoodoo, ascon` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Builds exact Boolean expressions for differentials and verifies trails via SAT; applies the method to Gimli, Ascon and Xoodoo, including XoodooSat for 3/4-round trail cores and the invalidity of a 4-round Ascon differential used in a forgery attack.
- **知识库审校注记**：XoodooSat 代码 https://github.com/HuinaLi/XoodooSat；Gimli/Ascon/Xoodoo 的 SAT 验证工具。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_419_li2022_algsat`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.0s`（命令：`symagent repro-paper eprint-2022-1641`）。
- **实测核心指标**：
  - `algsat_chi3_clauses`: `35`
  - `valid_trail_sat`: `True`
  - `invalid_trail_unsat`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **Xoodoo / Xoodyak 3-bit χ 层对称性**：Xoodoo 的 3-bit χ 层正逆向代数次数均为 2（不同于 Keccak 的 2/3 非对称），复现零和或条件立方攻击时须区分置换区分器与带密钥 AEAD 恢复。
- **Ascon 5-bit χ S 盒与海绵率/容量**：Ascon 5-bit S 盒正向代数次数为 2、逆向次数为 3、DU=8、NL=8；分析置换本身（无率/容量约束）与分析完整 Ascon-128/Ascon-Hash（NIST SP 800-232）的安全口径截然不同。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2022-1641
symagent repro-paper eprint-2022-1641 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
