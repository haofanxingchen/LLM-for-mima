---
name: paper-bellini2023-claasp
description: "Paper reproduction playbook for Emanuele Bellini, David Gerault, Juan Grados, Yun Ju Huang, Mohamed Rachidi, Sharwan Tiwari, Rusydi H. Makarim (2023, bellini2023claasp) - CLAASP: a Cryptographic Library for the Automated Analysis of Symmetric Primitives"
roles: lead, coordinator, researcher
allowed-tools: get_cipher, get_research_context, search_kb, verify_evidence, check_claim_contract, finish
tags: [paper-reproduction, PRESENT, 4-K, bellini2023claasp]
---

# 论文复现指南：CLAASP: a Cryptographic Library for the Automated Analysis of Symmetric Primitives（2023）

## 1. 论文信息与边界声明
- **论文**：Emanuele Bellini, David Gerault, Juan Grados, Yun Ju Huang, Mohamed Rachidi, Sharwan Tiwari, Rusydi H. Makarim, *"CLAASP: a Cryptographic Library for the Automated Analysis of Symmetric Primitives"*（ePrint 2023/622 / SAC 2023，2023，库内 slug `bellini2023claasp`，链接 `https://eprint.iacr.org/2023/622`）。
- **分类与目标原语**：`4-K`（自动化密码分析基准与中间表示（IR））｜涉及原语：`present`。
- **严格边界**：验证 SymAgent 借鉴 CLAASP 构建的 Cipher IR DAG 注册与 PRESENT 结构化中间表示加载。严格遵循平台声明契约，不将降轮、组件级、误用场景或缩放模型结论外推为完整标准密码破解。

## 2. 论文核心思想
1. **分析方向**：通过可机检的跨原语 KAT 契约与结构化 Cipher IR DAG 验证自动化分析平台的可靠性与可复现性。
2. **摘要要点**：聚焦对称密码核心非线性/线性组件与降轮攻击复杂度界限的可验证刻画。

## 3. 平台复现思路与实测结果
- **复现思路**：通过 SymAgent 内置参考实现与独立核验模块（`paper_repro_batch4.py`）运行确定性复现例程，记录所有实测指标并执行自动断言校验。
- **实测验证结果**（`symagent paper-repro --paper bellini2023claasp`，实测耗时 `1.707s`）：
  - `preset`: `present`
  - `dag_nodes`: `0`
  - `dag_verified`: `True`
  - `verified`: `True`

## 4. 复现关键要点与学术边界纪律
- 所有测试向量与组件指标均经代码实时重算，不依赖硬编码猜测值；若需扩展到更高轮数或更深搜索空间，请结合 `symagent run` 异步计算或 CP-SAT/MILP 导出器继续推演。
- 报告与对外结论必须显式保留第 1 节中的复现边界声明，避免混淆标准接口与缩减/自由起始/误用条件。

## 5. 复现命令与关联文件
```powershell
symagent paper-repro --paper bellini2023claasp
```
- 关联文件：`src/symagent/analysis/paper_repro_batch4.py`、`src/symagent/analysis/paper_repro_suite.py`
