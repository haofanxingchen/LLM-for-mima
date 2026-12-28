---
name: paper-yuan2026-pilot-sailor
description: "Paper reproduction playbook for Yufei Yuan, Yaoda Hu, Yixin Zhang, Lei Zhang, Wenling Wu (2026, eprint-2026-1687-pilot-sailor) - Theoretical Open Problems in Symmetric Cryptography: Verifiable LLM-Guided Analysis"
roles: lead, theorist, experimenter, verifier
tags: [paper-reproduction, PRESENT, 4-LLM-agent, eprint-2026-1687-pilot-sailor]
---

# 论文复现指南：Theoretical Open Problems in Symmetric Cryptography: Verifiable LLM-Guided Analysis（2026）

## 1. 论文信息与边界声明
- **论文**：Yufei Yuan, Yaoda Hu, Yixin Zhang, Lei Zhang, Wenling Wu, *"Theoretical Open Problems in Symmetric Cryptography: Verifiable LLM-Guided Analysis"*（IACR ePrint 2026/1687，2026；分类 `4-LLM-agent`；库内 slug `eprint-2026-1687-pilot-sailor`）。
- **原始链接**：https://eprint.iacr.org/2026/1687
- **研究领域与目标原语**：LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）｜关联算法：`present`。
- **严格边界**：复现 Pilot–Sailor 验证门范式：对 PRESENT S 盒 Parseval 恒等式与 DDT 行和定理执行穷举机器检查；非 Lean/Coq 证明助手集成。严格遵守平台科学边界纪律，不将缩减轮、组件级、弱密钥、小域或缩放参数结论外推为完整标准密码破解。

## 2. 论文核心要点
- **核心定位**：该工作聚焦 `LLM 智能体与知识驱动自动化密码分析（LLM Agent / Knowledge Graph / Verifier Gate）`，针对 `present` 相关结构或分析方法提出核心理论、构造、攻击路径或自动化验证机制。
- **核心摘要与技术机制**：Pilot–Sailor 框架：Pilot 提出中间命题与证明计划，Sailor 尝试形式证明，证明助手只把已检查声明加入已验证上下文；用于布尔函数与对称密码的 14 个数学案例。
- **知识库审校注记**：为“LLM 提出假设 + 形式化验证门”提供直接范式；平台可把 proof assistant 作为 verifier 后端之一。

## 3. 平台复现方案与实测结果（已独立复核 `verified=True`）
- **复现实现**：`src/symagent/analysis/paper_repro_batch13.py::_repro_479_pilot_sailor2026`（固定确定性种子，实时计算并执行自动断言校验，不依赖硬编码猜测值）。
- **实测耗时**：`0.001s`（命令：`symagent repro-paper eprint-2026-1687-pilot-sailor`）。
- **实测核心指标**：
  - `parseval_theorem_checked`: `True`
  - `ddt_row_sum_theorem_checked`: `True`
  - `verified`: `True`

## 4. 复现注意事项与易错陷阱
- **幻觉防护与独立验证门**：LLM 或自主智能体提出的任何密码分析声明（区分器、攻击复杂度、数学定理）必须经过确定性代码或形式化求解器的独立复核，并强制执行未见样本/负对照检验。
- **PRESENT 位序与 P 层对齐**：S 盒输出经 64-bit 比特置换 `P(i)=(16*i)%63`（`P(63)=63`）打散至跨半字节位置，积分/线性/差分掩码必须与 `ciphers/present.py` 的位编号严格一致。
- **可复现与声明纪律**：对外输出或扩展至更高轮数/更大搜索空间时，务必保持确定性种子、显式保留第 1 节中的严格边界声明，并对负对照/独立参考实现交叉核验。

## 5. 复现命令与关联文件
```powershell
symagent repro-paper eprint-2026-1687-pilot-sailor
symagent repro-paper eprint-2026-1687-pilot-sailor --json
```
- Agent 工具：`reproduce_paper`、`list_paper_reproductions`、`search_kb`
- 复现模块：`src/symagent/analysis/paper_repro_batch13.py`、`src/symagent/analysis/paper_repro_suite.py`
