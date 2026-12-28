---
name: paper-derbez2022-fast-milp-division
description: "Paper reproduction playbook for Patrick Derbez, Baptiste Lambin (2022, eprint-2022-753) - Fast MILP Models for Division Property"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, ARIA, 1.3-K, eprint-2022-753]
---

# 论文复现指南：Fast MILP Models for Division Property（2022）

## 1. 论文信息与边界声明
- **论文**：Patrick Derbez, Baptiste Lambin, *"Fast MILP Models for Division Property"*（IACR Transactions on Symmetric Cryptology 2022(2), 289-321 / ePrint 2022/753，2022；分类 `1.3-K`；库内 slug `eprint-2022-753`）。
- **原始链接**：https://eprint.iacr.org/2022/753
- **研究领域与目标原语**：对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）｜关联算法：`present, aria`。
- **严格边界**：联合运行 3 轮 PRESENT 可分性模型与 ARIA 对合扩散层核验；不含 5 轮 ARIA 大规模惰性约束 MILP 搜索。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `对称密码设计理论、标准原语、工作模式与自动化建模框架（Design / Modes / Textbooks / Solvers）`，针对 `present, aria` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Shows how lazy constraints and simpler base models can speed up MILP-based division-property searches while keeping exactness, introduces a Quine-McCluskey variant for the setting, and handles large Super-S-box transition sets; improves several previous distinguisher searches and reaches 5-round ARIA.
- **知识库审校注记**：代码 https://github.com/FastMILPDivisionProperty/FastMILPDivision；适合接入积分/division 自动搜索。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch11.py::_repro_420_derbez2022_fast_milp_division`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`1.299s`（命令：`symagent repro-paper eprint-2022-753`）。
- **实测核心指标**：
  - `present_3r_div_sampled_balanced`: `4`
  - `aria_involutional_ok`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **设计规范与跨模型一致性**：对算法规范类文献应以官方 KAT 双向一致性与核心组件不变量（DU/NL/deg/BN）为铁律；对工作模式（GCM/GCM-SIV/HCTR2/Adiantum）必须严格区分原语安全与模式误用边界。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2022-753
symagent repro-paper eprint-2022-753 --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch11.py`、`src/symagent/analysis/paper_repro_suite.py`
